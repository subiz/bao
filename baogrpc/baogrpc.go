// Package baogrpc puts bao identity tokens on gRPC calls between services.
//
// Caller:
//
//	ts := bao.NewTokenSource("user") // the service called
//	conn, err := grpc.NewClient("user:8080",
//		grpc.WithTransportCredentials(creds),
//		grpc.WithPerRPCCredentials(baogrpc.PerRPC(ts)))
//
// Receiver (the service "user"):
//
//	v, err := bao.NewVerifier(ctx, "user")
//	srv := grpc.NewServer(
//		grpc.ChainUnaryInterceptor(baogrpc.UnaryServerInterceptor(v, baogrpc.Enforce)),
//		grpc.ChainStreamInterceptor(baogrpc.StreamServerInterceptor(v, baogrpc.Enforce)))
//
//	// in a handler
//	caller := baogrpc.Caller(ctx) // "api"
//
// Start a service with AuditOnly: calls are checked and every call that
// Enforce would refuse is logged, but none is refused. Switch to Enforce
// once the log is quiet.
package baogrpc

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/subiz/bao"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// PerRPC returns credentials that send "authorization: Bearer <token>" with
// every call. They do not require TLS yet; TLS comes with OpenBao PKI.
func PerRPC(ts *bao.TokenSource) credentials.PerRPCCredentials {
	return perRPC{ts: ts}
}

type perRPC struct{ ts *bao.TokenSource }

func (p perRPC) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	token, err := p.ts.Token(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

func (perRPC) RequireTransportSecurity() bool { return false }

// Mode says what a server interceptor does with a call it would refuse.
type Mode int

const (
	// Enforce refuses it: Unauthenticated without a valid token,
	// PermissionDenied when the caller is not on the access list.
	Enforce Mode = iota
	// AuditOnly logs it and lets it through.
	AuditOnly
)

type callerKey struct{}

// Caller is the service that made the call, "" when it was not
// authenticated (only possible with AuditOnly).
func Caller(ctx context.Context) string {
	s, _ := ctx.Value(callerKey{}).(string)
	return s
}

// UnaryServerInterceptor checks the token and the access list of every
// unary call.
func UnaryServerInterceptor(v *bao.Verifier, mode Mode) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := authorize(ctx, v, mode, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamServerInterceptor checks the token and the access list of every
// stream when it opens.
func StreamServerInterceptor(v *bao.Verifier, mode Mode) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := authorize(ss.Context(), v, mode, info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &stream{ServerStream: ss, ctx: ctx})
	}
}

type stream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *stream) Context() context.Context { return s.ctx }

func authorize(ctx context.Context, v *bao.Verifier, mode Mode, method string) (context.Context, error) {
	claims, err := v.Authorize(ctx, bearer(ctx))
	if err == nil {
		return context.WithValue(ctx, callerKey{}, claims.Service), nil
	}
	code := codes.Unauthenticated
	caller := ""
	if errors.Is(err, bao.ErrNotAllowed) {
		code, caller = codes.PermissionDenied, claims.Service
	}
	if mode == AuditOnly {
		audit.log(method, caller, err)
		return context.WithValue(ctx, callerKey{}, caller), nil
	}
	return ctx, status.Error(code, err.Error())
}

// bearer is the token of the only authorization header, "" otherwise.
func bearer(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// audit logs each (method, caller, reason) at most once a minute, so a busy
// service does not flood its log.
var audit = &auditLog{last: map[string]time.Time{}}

type auditLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (a *auditLog) log(method, caller string, err error) {
	key := method + "|" + caller + "|" + err.Error()
	now := time.Now()
	a.mu.Lock()
	if now.Sub(a.last[key]) < time.Minute {
		a.mu.Unlock()
		return
	}
	if len(a.last) > 10000 {
		a.last = map[string]time.Time{}
	}
	a.last[key] = now
	a.mu.Unlock()
	if caller == "" {
		caller = "unauthenticated"
	}
	log.Printf("baogrpc: AuditOnly: would refuse %s from %s: %v", method, caller, err)
}
