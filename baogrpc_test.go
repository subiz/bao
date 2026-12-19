package bao_test

import (
	"context"
	"net"
	"testing"

	"github.com/subiz/bao"
	"github.com/subiz/bao/baogrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// startUser starts the gRPC service "user" with the interceptors and
// returns a function that calls it, and the caller its handler saw.
func startUser(t *testing.T, mode baogrpc.Mode) func(opts ...grpc.DialOption) (string, error) {
	t.Helper()
	v, err := bao.NewVerifier(context.Background(), "user")
	if err != nil {
		t.Fatal(err)
	}
	var seen string
	record := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		seen = baogrpc.Caller(ctx)
		return h(ctx, req)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.ChainUnaryInterceptor(baogrpc.UnaryServerInterceptor(v, mode), record),
		grpc.ChainStreamInterceptor(baogrpc.StreamServerInterceptor(v, mode)))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return func(opts ...grpc.DialOption) (string, error) {
		seen = ""
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
		conn, err := grpc.NewClient("passthrough:///user", opts...)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, err = healthpb.NewHealthClient(conn).Check(context.Background(), &healthpb.HealthCheckRequest{})
		return seen, err
	}
}

func TestGRPCEnforce(t *testing.T) {
	setClaims, _ := bao.FakeOpenBaoForTest(t) // secret/acl/user: api, call
	call := startUser(t, baogrpc.Enforce)

	caller, err := call(grpc.WithPerRPCCredentials(baogrpc.PerRPC(bao.NewTokenSource("user"))))
	if err != nil || caller != "api" {
		t.Fatalf("api: caller %q, %v", caller, err)
	}
	if _, err := call(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("no token: %v", err)
	}
	setClaims(map[string]any{"service_account": "billing", "k8s_namespace": "default"})
	if _, err := call(grpc.WithPerRPCCredentials(baogrpc.PerRPC(bao.NewTokenSource("user")))); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("billing: %v", err)
	}
}

func TestGRPCAuditOnly(t *testing.T) {
	setClaims, _ := bao.FakeOpenBaoForTest(t)
	call := startUser(t, baogrpc.AuditOnly)
	setClaims(map[string]any{"service_account": "billing", "k8s_namespace": "default"})
	caller, err := call(grpc.WithPerRPCCredentials(baogrpc.PerRPC(bao.NewTokenSource("user"))))
	if err != nil || caller != "billing" {
		t.Fatalf("AuditOnly must let billing through: caller %q, %v", caller, err)
	}
	if caller, err := call(); err != nil || caller != "" {
		t.Fatalf("AuditOnly without token: caller %q, %v", caller, err)
	}
}
