package ptls_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestPTLS_ReplayAttack_Fallback(t *testing.T) {
	caCertPEM, caKeyPEM, _, _ := generateTestCA(t)
	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var psk [32]byte
	copy(psk[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})

	fallbackAddr, closeFallback, _ := startDummyFallbackServer(t)
	defer closeFallback()
	fbHost, fbPort := parseHostPort(t, fallbackAddr)

	serverOpts := option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "image.apple.com",
		PTLS: &option.InboundPTLSOptions{
			Enabled:       true,
			PSK:           badoption.Listable[string]{pskHex},
			CACertificate: badoption.Listable[string]{string(caCertPEM)},
			CAKey:         badoption.Listable[string]{string(caKeyPEM)},
			Fallback: &option.InboundPTLSFallbackOptions{
				Server:     fbHost,
				ServerPort: fbPort,
			},
			TimeTolerance:    badoption.Duration(30 * time.Second),
			ReplayCacheSize:  1000,
			HandshakeTimeout: badoption.Duration(2 * time.Second),
		},
	}

	server, err := ptls.NewServer(context.Background(), nil, serverOpts)
	if err != nil {
		t.Fatalf("创建 PTLS Server 失败: %v", err)
	}
	defer server.Close()

	initialHeader := make([]byte, 76)
	initialHeader[0] = 0x16
	initialHeader[1], initialHeader[2] = 0x03, 0x01
	initialHeader[3], initialHeader[4] = 0x00, 0x47
	initialHeader[5] = 0x01
	clientRand := make([]byte, 32)
	_, _ = rand.Read(clientRand)
	copy(initialHeader[11:43], clientRand)
	initialHeader[43] = 32

	sessID := ptls.PackSessionID(&psk, clientRand, time.Now())
	copy(initialHeader[44:76], sessID[:])

	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()

	var sErr1 error
	var wg1 sync.WaitGroup
	wg1.Add(1)
	go func() {
		defer wg1.Done()
		conn, _ := listener.Accept()
		if conn != nil {
			_, sErr1 = server.ServerHandshake(context.Background(), conn)
		}
	}()

	c1, _ := net.Dial("tcp", listener.Addr().String())
	_, _ = c1.Write(initialHeader)
	c1.Close()
	wg1.Wait()

	if errors.Is(sErr1, ptls.ErrFallbackCompleted) {
		t.Fatalf("第一次合法凭据不应触发 Fallback: %v", sErr1)
	}

	var sErr2 error
	var wg2 sync.WaitGroup
	wg2.Add(1)
	go func() {
		defer wg2.Done()
		conn, _ := listener.Accept()
		if conn != nil {
			_, sErr2 = server.ServerHandshake(context.Background(), conn)
		}
	}()

	c2, _ := net.Dial("tcp", listener.Addr().String())
	defer c2.Close()
	_, _ = c2.Write(initialHeader)

	reply := make([]byte, 256)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := c2.Read(reply)
	wg2.Wait()

	if !errors.Is(sErr2, ptls.ErrFallbackCompleted) {
		t.Fatalf("重放攻击未被拦截到 Fallback，错误: %v", sErr2)
	}
	if !bytes.Contains(reply[:n], []byte("FALLBACK_SUCCESS")) {
		t.Fatal("重放攻击未收到 Fallback 目标响应")
	}
}

func TestPTLS_ReplayCache(t *testing.T) {
	tolerance := 200 * time.Millisecond

	t.Run("Normal_Step_Rotation_3_Buckets", func(t *testing.T) {
		cache := ptls.NewReplayCache(65536, tolerance)
		tag := []byte("step_rot_tag_12345678901")
		t0 := time.Now()

		if !cache.CheckAndAdd(tag, t0) {
			t.Fatal("初次消费凭据被拒绝")
		}
		if cache.CheckAndAdd(tag, t0.Add(50*time.Millisecond)) {
			t.Fatal("current 桶内重放凭据未被拦截")
		}

		t1 := t0.Add(210 * time.Millisecond)
		if cache.CheckAndAdd(tag, t1) {
			t.Fatal("previous 桶内凭据未被拦截")
		}

		t2 := t1.Add(210 * time.Millisecond)
		if cache.CheckAndAdd(tag, t2) {
			t.Fatal("older 桶内凭据未被拦截")
		}

		t3 := t2.Add(210 * time.Millisecond)
		if !cache.CheckAndAdd(tag, t3) {
			t.Fatal("凭据在 3 个轮转周期后未成功刷新释放")
		}
	})

	t.Run("Long_Silence_Direct_Reset_3xTolerance", func(t *testing.T) {
		cache := ptls.NewReplayCache(65536, tolerance)
		tag := []byte("silence_tag_123456789012")
		t0 := time.Now()

		if !cache.CheckAndAdd(tag, t0) {
			t.Fatal("初次消费失败")
		}

		tLong := t0.Add(650 * time.Millisecond)
		if !cache.CheckAndAdd(tag, tLong) {
			t.Fatal("长时静默 (>3*tolerance) 后未触发全量重置")
		}
		if cache.CheckAndAdd(tag, tLong.Add(10*time.Millisecond)) {
			t.Fatal("全量重置后新写入的凭据未生效拦截")
		}
	})

	t.Run("Time_Rollback_Recovery", func(t *testing.T) {
		cache := ptls.NewReplayCache(65536, tolerance)
		tag1 := []byte("rollback_tag_1_123456789")
		tag2 := []byte("rollback_tag_2_123456789")
		t0 := time.Now()

		if !cache.CheckAndAdd(tag1, t0) {
			t.Fatal("tag1 首次写入失败")
		}

		tRollback := t0.Add(-10 * time.Second)
		if !cache.CheckAndAdd(tag2, tRollback) {
			t.Fatal("时钟回拨后写入 tag2 失败")
		}
		if cache.CheckAndAdd(tag2, tRollback.Add(10*time.Millisecond)) {
			t.Fatal("时钟回拨后写入的 tag2 未被当前桶拦截")
		}
	})
}

func TestPTLS_Replay_FutureDrift_AttackMitigation(t *testing.T) {
	tolerance := 30 * time.Second
	cache := ptls.NewReplayCache(65536, tolerance)
	tag := []byte("future_drift_attack_tag1")
	t0 := time.Now()

	_ = cache.CheckAndAdd([]byte("shard_align_padding_tag0"), t0.Add(-25*time.Second))

	if !cache.CheckAndAdd(tag, t0) {
		t.Fatal("初次消费时钟超前凭据失败")
	}

	t5 := t0.Add(5 * time.Second)
	dummy1 := []byte("trigger_rotate_1_tag0000")
	dummy1[0] = tag[0]
	_ = cache.CheckAndAdd(dummy1, t5)

	t35 := t0.Add(35 * time.Second)
	dummy2 := []byte("trigger_rotate_2_tag0000")
	dummy2[0] = tag[0]
	_ = cache.CheckAndAdd(dummy2, t35)

	t40 := t0.Add(40 * time.Second)
	if cache.CheckAndAdd(tag, t40) {
		t.Fatal("严重安全漏洞: 时钟超前凭据在 40s 时穿透了防重放缓存！")
	}

	t95 := t0.Add(95 * time.Second)
	if !cache.CheckAndAdd(tag, t95) {
		t.Fatal("凭据在超时后未被正常释放")
	}
}

func TestPTLS_Replay_DynamicCapacity_Formula(t *testing.T) {
	tolerance := 10 * time.Second

	t.Run("Default_Dynamic_Capacity_When_Unset", func(t *testing.T) {
		cache := ptls.NewReplayCache(0, tolerance)
		t0 := time.Now()

		oldTag := []byte("persistent_history_tag00")
		oldTag[0] = 0x00
		if !cache.CheckAndAdd(oldTag, t0) {
			t.Fatal("初次写入 oldTag 失败")
		}

		t1 := t0.Add(tolerance + 50*time.Millisecond)

		for i := 1; i <= 4094; i++ {
			var fillTag [24]byte
			fillTag[0] = 0x00
			binary.BigEndian.PutUint64(fillTag[1:9], uint64(i))
			if !cache.CheckAndAdd(fillTag[:], t1) {
				t.Fatalf("灌入配额内第 %d 条记录失败", i)
			}
		}

		if cache.CheckAndAdd(oldTag, t1) {
			t.Fatal("previous 历史桶在未满载状态下未能拦截重放！")
		}

		var tag4095, tag4096 [24]byte
		tag4095[0], tag4096[0] = 0x00, 0x00
		binary.BigEndian.PutUint64(tag4095[1:9], 4095)
		binary.BigEndian.PutUint64(tag4096[1:9], 4096)
		if !cache.CheckAndAdd(tag4095[:], t1) || !cache.CheckAndAdd(tag4096[:], t1) {
			t.Fatal("填满当前桶操作失败")
		}

		var overflowTag [24]byte
		overflowTag[0] = 0x00
		binary.BigEndian.PutUint64(overflowTag[1:9], 999999)
		if cache.CheckAndAdd(overflowTag[:], t1) {
			t.Fatal("单分片超出配额上限未触发熔断拒绝")
		}

		t2 := t1.Add(tolerance + 50*time.Millisecond)
		if cache.CheckAndAdd(oldTag, t2) {
			t.Fatal("历史 older 桶因上一周期的满载溢出遭到提前破坏！")
		}
	})

	t.Run("Explicit_MaxSize_Priority_Override", func(t *testing.T) {
		explicitMaxSize := 160
		cache := ptls.NewReplayCache(explicitMaxSize, tolerance)
		now := time.Now()

		for i := 1; i <= 10; i++ {
			var tag [24]byte
			tag[0] = 0x00
			binary.BigEndian.PutUint64(tag[1:9], uint64(i))
			if !cache.CheckAndAdd(tag[:], now) {
				t.Fatalf("配额内第 %d 条记录写入失败", i)
			}
		}

		var overflowTag [24]byte
		overflowTag[0] = 0x00
		binary.BigEndian.PutUint64(overflowTag[1:9], 11)
		if cache.CheckAndAdd(overflowTag[:], now) {
			t.Fatal("严重漏洞: 显式配置 replay_cache_size=160 未生效，单片超过 10 条仍被放行！")
		}
	})
}

func TestPTLS_Replay_Concurrent_Hammer(t *testing.T) {
	base := ptls.NewReplayCache(65536, 10*time.Second)

	const concurrency = 100
	const operationsPerRoutine = 50

	var tlsSuccessCount int64
	var wg sync.WaitGroup
	wg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(routineID int) {
			defer wg.Done()
			now := time.Now()
			for j := 0; j < operationsPerRoutine; j++ {
				var tag [24]byte
				tag[0] = byte(j % 16)
				binary.BigEndian.PutUint64(tag[1:9], uint64(j))
				if base.CheckAndAdd(tag[:], now) {
					atomic.AddInt64(&tlsSuccessCount, 1)
				}
			}
		}(i)
	}
	wg.Wait()

	if tlsSuccessCount != 50 {
		t.Fatalf("TLS 并发查重存在数据竞态: 期望成功 50 次, 实际成功 %d 次", tlsSuccessCount)
	}
}