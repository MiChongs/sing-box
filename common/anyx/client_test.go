package anyx

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

// TestClient_LearnServerPaddingMD5_Lifecycle 验证客户端从初始状态、拦截服务端更新帧学习 MD5，
// 以及在新会话中生效并上报的完整生命周期。
func TestClient_LearnServerPaddingMD5_Lifecycle(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client, err := NewClient(ClientOptions{
		Password:      "test-password",
		PaddingScheme: []byte("off"),
		DialOut: func(ctx context.Context) (net.Conn, error) {
			return clientConn, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// 1. 验证初始状态：上报值应为本地策略生成的 MD5 ("off")
	if initialMD5 := client.getReportedMD5(); initialMD5 != "off" {
		t.Fatalf("expected initial reported MD5 'off', got %q", initialMD5)
	}

	// 2. 建立首个客户端会话并启动读循环
	sess := newClientSession(client, clientConn)
	defer sess.Close()

	// 验证首个会话握手配置帧中携带的是初始 MD5
	initialSettings := parseSettings(sess.pending.Bytes()[frameOverhead:])
	if initialSettings[settingPaddingMD5] != "off" {
		t.Fatalf("expected first session pending MD5 'off', got %q", initialSettings[settingPaddingMD5])
	}

	go func() {
		_ = sess.readLoop()
	}()

	// 3. 模拟服务端推送自定义 scheme 帧 (commandUpdatePaddingScheme)
	serverScheme := []byte("stop=4\n0=100-200\n1=300-400\n2=500-600\n3=700-800")
	sum := md5.Sum(serverScheme)
	expectedServerMD5 := hex.EncodeToString(sum[:])

	frame := make([]byte, frameOverhead+len(serverScheme))
	putFrameHeader(frame[:frameOverhead], commandUpdatePaddingScheme, 0, len(serverScheme))
	copy(frame[frameOverhead:], serverScheme)

	writeDone := make(chan error, 1)
	go func() {
		_, err := serverConn.Write(frame)
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("server write frame failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server write timed out")
	}

	// 轮询等待客户端异步消费并更新状态
	timeout := time.After(2 * time.Second)
	learned := false
	for !learned {
		select {
		case <-timeout:
			t.Fatalf("timed out waiting for client to learn server MD5; current: %q", client.getReportedMD5())
		default:
			if client.getReportedMD5() == expectedServerMD5 {
				learned = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// 4. 验证后续新建物理会话的配置帧中是否已自动装配服务端 MD5
	cConn2, sConn2 := net.Pipe()
	defer cConn2.Close()
	defer sConn2.Close()

	sess2 := newClientSession(client, cConn2)
	defer sess2.Close()

	subsequentSettings := parseSettings(sess2.pending.Bytes()[frameOverhead:])
	if got := subsequentSettings[settingPaddingMD5]; got != expectedServerMD5 {
		t.Fatalf("expected subsequent session pending MD5 %q, got %q", expectedServerMD5, got)
	}
}

// TestClient_HandleUpdatePaddingScheme_EdgeCases 验证零长度异常帧及连接异常截断时的容错机制
func TestClient_HandleUpdatePaddingScheme_EdgeCases(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Password:      "test-password",
		PaddingScheme: []byte("off"),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	sess := newClientSession(client, clientConn)
	defer sess.Close()
	defer serverConn.Close()

	// 1. 验证 length = 0 时直接返回且状态不变
	if err := sess.handleUpdatePaddingScheme(0); err != nil {
		t.Fatalf("expected nil error on length=0, got %v", err)
	}
	if client.getReportedMD5() != "off" {
		t.Fatalf("expected MD5 to remain 'off', got %q", client.getReportedMD5())
	}

	// 2. 验证对端提前断开导致读截断时的错误捕获（不发生 panic 与悬挂）
	serverConn.Close()
	if err := sess.handleUpdatePaddingScheme(32); err == nil {
		t.Fatal("expected error on truncated read, got nil")
	}
}

// TestClient_AutoPaddingReport 验证 auto 模式下初始生成 MD5 的合法性
func TestClient_AutoPaddingReport(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Password:      "test-password",
		PaddingScheme: []byte("auto"),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	md5Str := client.getReportedMD5()
	if len(md5Str) != 32 {
		t.Fatalf("expected 32-character hex MD5 string in auto mode, got %q (len=%d)", md5Str, len(md5Str))
	}
	if _, err := hex.DecodeString(md5Str); err != nil {
		t.Fatalf("expected valid hex string, got %q: %v", md5Str, err)
	}
}