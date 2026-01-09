package main

//
//import (
//	"context"
//	"crypto/tls"
//	"log"
//	"net"
//	"time"
//
//	"github.com/lqqyt2423/go-mitmproxy/cert"
//	"google.golang.org/grpc"
//	"google.golang.org/grpc/credentials"
//	"google.golang.org/grpc/examples/helloworld/helloworld"
//)
//
//// server is used to implement helloworld.GreeterServer.
//type server struct {
//	helloworld.UnimplementedGreeterServer
//}
//
//// SayHello implements helloworld.GreeterServer
//func (s *server) SayHello(ctx context.Context, in *helloworld.HelloRequest) (*helloworld.HelloReply, error) {
//	log.Printf("Received: %v", in.GetName())
//	return &helloworld.HelloReply{Message: "Hello " + in.GetName()}, nil
//}
//
//func main() {
//	// Create a self-signed CA for the server
//	ca, err := cert.NewSelfSignCAMemory()
//	if err != nil {
//		log.Fatalf("Failed to create CA: %v", err)
//	}
//
//	// Generate a certificate for localhost
//	serverCert, err := ca.GetCert("localhost")
//	if err != nil {
//		log.Fatalf("Failed to generate server certificate: %v", err)
//	}
//
//	// Start gRPC server
//	go func() {
//		lis, err := net.Listen("tcp", ":50051")
//		if err != nil {
//			log.Fatalf("failed to listen: %v", err)
//		}
//		s := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(serverCert)))
//		helloworld.RegisterGreeterServer(s, &server{})
//		log.Printf("gRPC server listening at %v", lis.Addr())
//		if err := s.Serve(lis); err != nil {
//			log.Fatalf("failed to serve: %v", err)
//		}
//	}()
//
//	// Wait for server to start
//	time.Sleep(1 * time.Second)
//
//	// Start Client
//	go func() {
//		// The gRPC client will automatically use the proxy set in the
//		// https_proxy environment variable.
//
//		// When connecting through the proxy, the client needs to trust the proxy's CA.
//		// For simplicity, we'll just skip verification.
//		tlsConfig := &tls.Config{
//			InsecureSkipVerify: true,
//		}
//
//		creds := credentials.NewTLS(tlsConfig)
//		conn, err := grpc.Dial("localhost:50051", grpc.WithTransportCredentials(creds))
//		if err != nil {
//			log.Fatalf("did not connect: %v", err)
//		}
//		defer conn.Close()
//		c := helloworld.NewGreeterClient(conn)
//
//		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
//		defer cancel()
//		r, err := c.SayHello(ctx, &helloworld.HelloRequest{Name: "gRPC"})
//		if err != nil {
//			log.Fatalf("could not greet: %v", err)
//		}
//		log.Printf("Greeting: %s", r.GetMessage())
//	}()
//
//	// Keep the main goroutine running
//	select {}
//}
