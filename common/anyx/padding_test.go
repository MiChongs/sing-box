package anyx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type mockWriteConn struct {
	net.Conn
	buf    bytes.Buffer
	writes [][]byte
}

func (c *mockWriteConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	c.writes = append(c.writes, cp)
	return c.buf.Write(p)
}

func buildTestPSHFrame(streamID uint32, payload []byte) []byte {
	frame := make([]byte, frameOverhead+len(payload))
	putFrameHeader(frame[:frameOverhead], commandPSH, streamID, len(payload))
	copy(frame[frameOverhead:], payload)
	return frame
}

func parseWireStream(t *testing.T, raw []byte, maxWasteLimit int) (payloads [][]byte, wasteCount int) {
	t.Helper()
	r := bytes.NewReader(raw)
	var header [frameOverhead]byte
	for {
		_, err := io.ReadFull(r, header[:])
		if err == io.EOF {
			return payloads, wasteCount
		}
		require.NoError(t, err, "truncated frame header on wire")
		cmd := header[0]
		length := int(binary.BigEndian.Uint16(header[5:7]))
		body := make([]byte, length)
		_, err = io.ReadFull(r, body)
		require.NoError(t, err, "truncated frame body on wire")
		switch cmd {
		case commandPSH:
			payloads = append(payloads, body)
		case commandWaste:
			require.LessOrEqual(t, length, maxWasteLimit, "waste frame length exceeds limit")
			for i, b := range body {
				require.Zero(t, b, "waste frame byte %d must be zero", i)
			}
			wasteCount++
		default:
			t.Fatalf("unexpected frame command on wire: %d", cmd)
		}
	}
}

func countRowFeatures(ranges []paddingRange) (cCount int, intervalCount int, mainCount int) {
	for _, item := range ranges {
		switch {
		case item.minSize == paddingCheckMark:
			cCount++
		case item.minSize >= 10 && item.minSize <= 30 && item.maxSize <= 40:
			intervalCount++
		default:
			mainCount++
		}
	}
	return cCount, intervalCount, mainCount
}

func assertScopeBounds(t *testing.T, start, end, minBound, maxBound int) {
	t.Helper()
	require.GreaterOrEqual(t, start, minBound)
	require.LessOrEqual(t, start, maxBound)
	lowEnd := (start + maxBound) / 2
	highEnd := maxBound + (maxBound-minBound)/2
	if lowEnd > highEnd {
		highEnd = lowEnd
	}
	require.GreaterOrEqual(t, end, lowEnd)
	require.LessOrEqual(t, end, highEnd)
	require.LessOrEqual(t, start, end)
}

func classifyAndAssertTokenBounds(t *testing.T, start, end int) (isInterval bool) {
	t.Helper()
	switch {
	case start >= 10 && start <= 30:
		assertScopeBounds(t, start, end, 10, 30)
		return true
	case start >= 100 && start <= 200:
		assertScopeBounds(t, start, end, 100, 200)
		return false
	case start >= 300 && start <= 400:
		assertScopeBounds(t, start, end, 300, 400)
		return false
	case start >= 500 && start <= 900:
		assertScopeBounds(t, start, end, 500, 900)
		return false
	default:
		t.Fatalf("token range %d-%d does not match interval or any mainCategory", start, end)
		return false
	}
}

func TestIsAutoPaddingMode(t *testing.T) {
	for _, mode := range []string{
		paddingModeAuto,
		paddingModeAutoHTTP,
		paddingModeAutoPerpetually,
		paddingModeAutoHTTPPerpetually,
	} {
		require.True(t, isAutoPaddingMode(mode), "mode %q must be recognized as auto", mode)
	}
	for _, mode := range []string{
		"",
		paddingModeOff,
		"stop=8",
		"loop=512",
		"auto ",
		"AUTO",
		"auto_https",
	} {
		require.False(t, isAutoPaddingMode(mode), "mode %q must not be recognized as auto", mode)
	}
}

func TestFastRandScopeAndSampleUnitCount(t *testing.T) {
	r := newFastRand()

	t.Run("scope_bounds", func(t *testing.T) {
		bounds := [][2]int{
			{10, 30},
			{34, 50},
			{100, 200},
			{100, 250},
			{300, 400},
			{500, 900},
			{42, 42},
		}
		for _, b := range bounds {
			for i := 0; i < 500; i++ {
				s, e := r.scope(b[0], b[1])
				assertScopeBounds(t, s, e, b[0], b[1])
			}
		}
	})

	t.Run("sample_unit_count_distribution", func(t *testing.T) {
		const samples = 36000
		counts := make(map[int]int, 4)
		for i := 0; i < samples; i++ {
			u := r.sampleUnitCount()
			require.GreaterOrEqual(t, u, 1)
			require.LessOrEqual(t, u, 4)
			counts[u]++
		}
		// 理论概率：P(1)=5/9, P(2)=2/9, P(3)=1/9, P(4)=1/9 (SE <= 0.0026)
		require.InDelta(t, 5.0/9.0, float64(counts[1])/samples, 0.02)
		require.InDelta(t, 2.0/9.0, float64(counts[2])/samples, 0.02)
		require.InDelta(t, 1.0/9.0, float64(counts[3])/samples, 0.02)
		require.InDelta(t, 1.0/9.0, float64(counts[4])/samples, 0.02)
	})
}

func TestGeneratePaddingSchemeDirectSyntax(t *testing.T) {
	cases := []struct {
		name      string
		httpMode  bool
		perpetual bool
		iters     int
	}{
		{"auto", false, false, 80},
		{"auto_http", true, false, 80},
		{"auto_perpetually", false, true, 10},
		{"auto_http_perpetually", true, true, 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stopValues := make(map[int]int)
			for iter := 0; iter < tc.iters; iter++ {
				raw := GenerateRandomPaddingScheme(tc.httpMode, tc.perpetual)
				require.NotEmpty(t, raw)
				text := string(raw)
				require.False(t, strings.HasSuffix(text, "\n"), "generated scheme must not have trailing newline")

				lines := strings.Split(text, "\n")
				require.GreaterOrEqual(t, len(lines), 2)

				// 严格校验首行控制键
				key, val, ok := strings.Cut(lines[0], "=")
				require.True(t, ok, "header line malformed: %q", lines[0])
				totalLines, err := strconv.Atoi(val)
				require.NoError(t, err, "header value not integer: %q", lines[0])
				if tc.perpetual {
					require.Equal(t, "loop", key)
					require.Equal(t, perpetualPaddingLines, totalLines)
				} else {
					require.Equal(t, "stop", key)
					require.GreaterOrEqual(t, totalLines, 6)
					require.LessOrEqual(t, totalLines, 10)
				}
				stopValues[totalLines]++

				// 总行数严格等于 1 + totalLines，键序号 0..totalLines-1 严格连续
				require.Len(t, lines, totalLines+1)
				totalIntervals := 0

				for idx := 0; idx < totalLines; idx++ {
					lineKey, lineVal, found := strings.Cut(lines[idx+1], "=")
					require.True(t, found, "line %d missing '=': %q", idx, lines[idx+1])
					require.Equal(t, strconv.Itoa(idx), lineKey, "line index out of order")
					require.NotEmpty(t, lineVal, "line %d has empty value", idx)

					tokens := strings.Split(lineVal, ",")
					require.NotEmpty(t, tokens)
					require.NotEqual(t, "c", tokens[0], "line %d must not start with 'c'", idx)
					require.NotEqual(t, "c", tokens[len(tokens)-1], "line %d must not end with 'c'", idx)

					if !tc.httpMode && idx == 0 {
						require.Len(t, tokens, 1, "https mode row 0 must have single range")
						sText, eText, cutOk := strings.Cut(tokens[0], "-")
						require.True(t, cutOk)
						s, err := strconv.Atoi(sText)
						require.NoError(t, err)
						e, err := strconv.Atoi(eText)
						require.NoError(t, err)
						assertScopeBounds(t, s, e, 34, 50)
						continue
					}
					if !tc.httpMode && idx == 1 {
						require.Len(t, tokens, 1, "https mode row 1 must have single range")
						sText, eText, cutOk := strings.Cut(tokens[0], "-")
						require.True(t, cutOk)
						s, err := strconv.Atoi(sText)
						require.NoError(t, err)
						e, err := strconv.Atoi(eText)
						require.NoError(t, err)
						assertScopeBounds(t, s, e, 100, 250)
						continue
					}

					prevWasC := false
					mainCount := 0
					cCount := 0
					for tIdx, tok := range tokens {
						require.NotEmpty(t, tok, "line %d token %d is empty in %q", idx, tIdx, lineVal)
						if tok == "c" {
							require.False(t, prevWasC, "line %d contains consecutive 'c' in %q", idx, lineVal)
							prevWasC = true
							cCount++
							continue
						}
						prevWasC = false
						sText, eText, cutOk := strings.Cut(tok, "-")
						require.True(t, cutOk, "line %d token %q missing '-'", idx, tok)
						s, err := strconv.Atoi(sText)
						require.NoError(t, err, "line %d token %q bad min", idx, tok)
						e, err := strconv.Atoi(eText)
						require.NoError(t, err, "line %d token %q bad max", idx, tok)
						require.LessOrEqual(t, s, e, "line %d token %q has inverted bounds", idx, tok)
						require.Less(t, e, defaultPaddingLimit, "line %d token %q exceeds defaultPaddingLimit", idx, tok)

						if classifyAndAssertTokenBounds(t, s, e) {
							totalIntervals++
						} else {
							mainCount++
						}
					}
					require.Equal(t, mainCount-1, cCount, "line %d: c count must equal mainCount-1 in %q", idx, lineVal)
				}

				// 确定性保底：任何生成的规则表必须包含至少 1 个短间隔
				require.GreaterOrEqual(t, totalIntervals, 1, "generated scheme must guarantee at least one short interval")
			}

			if !tc.perpetual {
				require.GreaterOrEqual(t, len(stopValues), 3, "finite mode stop value must vary across [6, 10], got %v", stopValues)
			}
		})
	}
}

func TestGenerateRecordPayloadSizesAndHandshake(t *testing.T) {
	factory, err := newPaddingFactory([]byte("stop=4\n0=50-50\n1=100-105,c,200-200\n2=c,300-300"))
	require.NoError(t, err)

	// 未知包号返回 nil
	require.Nil(t, factory.GenerateRecordPayloadSizes(3))
	require.Nil(t, factory.GenerateRecordPayloadSizes(99))

	// min == max 精确返回值
	require.Equal(t, []int{50}, factory.GenerateRecordPayloadSizes(0))
	require.Equal(t, 50, factory.GenerateHandshakePaddingSize())

	// min < max 返回 [min, max)，保留 paddingCheckMark，且呈现随机性
	seen := make(map[int]int)
	for i := 0; i < 100; i++ {
		sizes := factory.GenerateRecordPayloadSizes(1)
		require.Len(t, sizes, 3)
		require.GreaterOrEqual(t, sizes[0], 100)
		require.Less(t, sizes[0], 105)
		require.Equal(t, paddingCheckMark, sizes[1])
		require.Equal(t, 200, sizes[2])
		seen[sizes[0]]++
	}
	require.GreaterOrEqual(t, len(seen), 3, "random range [100, 105) should produce multiple distinct values")

	// 0= 首项为 c 或无 0= 记录时，GenerateHandshakePaddingSize 安全返回 0
	fMarkFirst, err := newPaddingFactory([]byte("stop=2\n0=c,100-200"))
	require.NoError(t, err)
	require.Zero(t, fMarkFirst.GenerateHandshakePaddingSize())

	fNoZero, err := newPaddingFactory([]byte("stop=2\n1=100-200"))
	require.NoError(t, err)
	require.Zero(t, fNoZero.GenerateHandshakePaddingSize())
}

func TestNewPaddingFactoryAllModesAndValidation(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		for _, raw := range []string{"off", "  off\n"} {
			factory, err := newPaddingFactory([]byte(raw))
			require.NoError(t, err)
			require.Equal(t, uint32(0), factory.stop)
			require.False(t, factory.perpetual)
			require.Empty(t, factory.records)
			require.Zero(t, factory.GenerateHandshakePaddingSize())
		}
	})

	t.Run("auto_presets", func(t *testing.T) {
		cases := []struct {
			mode          string
			wantPerpetual bool
			wantPrefix    string
		}{
			{paddingModeAuto, false, "stop="},
			{paddingModeAutoHTTP, false, "stop="},
			{paddingModeAutoPerpetually, true, "loop=512\n"},
			{paddingModeAutoHTTPPerpetually, true, "loop=512\n"},
		}
		for _, tc := range cases {
			t.Run(tc.mode, func(t *testing.T) {
				factory, err := newPaddingFactory([]byte(tc.mode))
				require.NoError(t, err)
				require.Equal(t, tc.wantPerpetual, factory.perpetual)
				require.True(t, strings.HasPrefix(string(factory.rawScheme), tc.wantPrefix))
				if tc.wantPerpetual {
					require.Equal(t, uint32(perpetualPaddingLines), factory.stop)
				} else {
					require.GreaterOrEqual(t, factory.stop, uint32(6))
					require.LessOrEqual(t, factory.stop, uint32(10))
				}
				for i := uint32(0); i < factory.stop; i++ {
					require.NotEmpty(t, factory.records[i], "missing record for packet %d", i)
				}
			})
		}
	})

	t.Run("manual_valid", func(t *testing.T) {
		fZero, err := newPaddingFactory([]byte("stop=0"))
		require.NoError(t, err)
		require.Equal(t, uint32(0), fZero.stop)
		require.False(t, fZero.perpetual)

		fStop, err := newPaddingFactory([]byte("stop=4\n0=30-30\n1=200-100\n2=300-400,c,500-600\n3=700-800"))
		require.NoError(t, err)
		require.Equal(t, uint32(4), fStop.stop)
		require.False(t, fStop.perpetual)
		require.Equal(t, []paddingRange{{minSize: 100, maxSize: 200}}, fStop.records[1])
		require.Equal(t, []paddingRange{
			{minSize: 300, maxSize: 400},
			{minSize: paddingCheckMark},
			{minSize: 500, maxSize: 600},
		}, fStop.records[2])

		fLoop, err := newPaddingFactory([]byte("loop=6\n0=30-40\n1=100-200\n2=200-300\n3=300-400\n4=400-500\n5=500-600"))
		require.NoError(t, err)
		require.Equal(t, uint32(6), fLoop.stop)
		require.True(t, fLoop.perpetual)

		fLoopOne, err := newPaddingFactory([]byte("loop=1\n0=50-80"))
		require.NoError(t, err)
		require.Equal(t, uint32(1), fLoopOne.stop)
		require.True(t, fLoopOne.perpetual)
	})

	t.Run("invalid_schemes", func(t *testing.T) {
		invalidCases := []struct {
			name string
			raw  string
		}{
			{"empty", ""},
			{"garbage", "not-a-kv"},
			{"missing_stop_and_loop", "0=30-30\n1=100-200"},
			{"both_stop_and_loop", "stop=8\nloop=8\n0=30-30"},
			{"negative_stop", "stop=-1\n0=30-30"},
			{"non_numeric_stop", "stop=abc\n0=30-30"},
			{"zero_loop", "loop=0\n0=30-30"},
			{"negative_loop", "loop=-5\n0=30-30"},
			{"non_numeric_loop", "loop=xyz\n0=30-30"},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := newPaddingFactory([]byte(tc.raw))
				require.Error(t, err)
				require.ErrorIs(t, err, ErrPaddingScheme)
			})
		}
	})
}

func TestGeneratePaddingSchemeStructureContracts(t *testing.T) {
	const iterations = 60

	t.Run("https_modes_preserve_fixed_prefix_and_real_burst", func(t *testing.T) {
		for _, mode := range []string{paddingModeAuto, paddingModeAutoPerpetually} {
			t.Run(mode, func(t *testing.T) {
				burstFiveOrSixObserved := false
				for iter := 0; iter < iterations; iter++ {
					factory, err := newPaddingFactory([]byte(mode))
					require.NoError(t, err)

					// 0= 固定前导与 GenerateHandshakePaddingSize 校验
					r0 := factory.records[0]
					require.Len(t, r0, 1)
					assertScopeBounds(t, r0[0].minSize, r0[0].maxSize, 34, 50)
					hs := factory.GenerateHandshakePaddingSize()
					require.GreaterOrEqual(t, hs, r0[0].minSize)
					require.LessOrEqual(t, hs, r0[0].maxSize)

					// 1= 固定首帧
					r1 := factory.records[1]
					require.Len(t, r1, 1)
					assertScopeBounds(t, r1[0].minSize, r1[0].maxSize, 100, 250)

					// 2..5 必含突发包 (4..6 段，即 3..5 个 c)，至多 1 行超过 3 个 c
					burstCandidateFound := false
					overThreeC := 0
					burstLimit := min(uint32(5), factory.stop-1)
					for p := uint32(2); p <= burstLimit; p++ {
						cCount, _, _ := countRowFeatures(factory.records[p])
						if cCount >= 3 {
							burstCandidateFound = true
						}
						if cCount >= 4 {
							overThreeC++
							burstFiveOrSixObserved = true
						}
						require.LessOrEqual(t, cCount, 5)
					}
					require.True(t, burstCandidateFound)
					require.LessOrEqual(t, overThreeC, 1)

					// 6..stop-1 严禁超过 4 段 (3 个 c)
					for p := uint32(6); p < factory.stop; p++ {
						cCount, _, _ := countRowFeatures(factory.records[p])
						require.LessOrEqual(t, cCount, 3, "non-burst row %d exceeded 4 units", p)
					}
				}
				// 5..6 段只能由 burstIdx 生成（sampleUnitCount 最大为 4），60 轮必命中（漏检概率 (1/3)^60）
				require.True(t, burstFiveOrSixObserved, "mode %s never generated a 5..6 unit burst packet", mode)
			})
		}
	})

	t.Run("http_modes_remove_fixed_prefix_and_burst", func(t *testing.T) {
		for _, mode := range []string{paddingModeAutoHTTP, paddingModeAutoHTTPPerpetually} {
			t.Run(mode, func(t *testing.T) {
				row0MainObserved := false
				row0MultiUnitObserved := false
				row1BeyondFixedObserved := false

				for iter := 0; iter < iterations; iter++ {
					factory, err := newPaddingFactory([]byte(mode))
					require.NoError(t, err)

					r0 := factory.records[0]
					require.NotEmpty(t, r0)
					require.NotEqual(t, paddingCheckMark, r0[0].minSize)
					hs := factory.GenerateHandshakePaddingSize()
					require.GreaterOrEqual(t, hs, 10)
					require.Less(t, hs, defaultPaddingLimit)

					c0, _, _ := countRowFeatures(r0)
					if r0[0].minSize >= 100 {
						row0MainObserved = true
					}
					if c0 >= 1 {
						row0MultiUnitObserved = true
					}

					c1, _, _ := countRowFeatures(factory.records[1])
					if c1 >= 1 || factory.records[1][0].maxSize > 325 {
						row1BeyondFixedObserved = true
					}

					for p := uint32(0); p < factory.stop; p++ {
						cCount, _, _ := countRowFeatures(factory.records[p])
						require.LessOrEqual(t, cCount, 3, "http mode row %d must not contain burst >4 units", p)
					}
				}

				require.True(t, row0MainObserved, "http mode row 0 must use variable ranges instead of fixed 34-58")
				require.True(t, row0MultiUnitObserved, "http mode row 0 must allow multi-unit c splits")
				require.True(t, row1BeyondFixedObserved, "http mode row 1 must not be confined to fixed 100-325")
			})
		}
	})
}

func TestPerpetualDensityConsistency(t *testing.T) {
	measure := func(schemes []*paddingFactory, startRow, endRow uint32) (cPerLine float64, intervalPerLine float64) {
		var totalLines, totalC, totalIntervals int
		for _, f := range schemes {
			limit := min(endRow, f.stop)
			for p := startRow; p < limit; p++ {
				cCount, intCount, _ := countRowFeatures(f.records[p])
				totalC += cCount
				totalIntervals += intCount
				totalLines++
			}
		}
		require.Greater(t, totalLines, 0)
		return float64(totalC) / float64(totalLines), float64(totalIntervals) / float64(totalLines)
	}

	// 每种永续模式抽 10 组 512 行，前半段与后半段各 >= 2500 行
	// 理论值：E[c/line] = 7/9 ≈ 0.7778 (SE ≈ 0.0206)，E[interval/line] = 41/180 ≈ 0.2278 (SE ≈ 0.0096)
	for _, tc := range []struct {
		mode      string
		frontFrom uint32
		frontTo   uint32
		backFrom  uint32
		backTo    uint32
	}{
		{paddingModeAutoPerpetually, 6, 256, 262, 512},
		{paddingModeAutoHTTPPerpetually, 0, 256, 256, 512},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			perpSchemes := make([]*paddingFactory, 10)
			for i := range perpSchemes {
				f, err := newPaddingFactory([]byte(tc.mode))
				require.NoError(t, err)
				perpSchemes[i] = f
			}

			frontC, frontInt := measure(perpSchemes, tc.frontFrom, tc.frontTo)
			backC, backInt := measure(perpSchemes, tc.backFrom, tc.backTo)

			require.InDelta(t, 7.0/9.0, frontC, 0.09, "front half c density out of expected range")
			require.InDelta(t, 7.0/9.0, backC, 0.09, "back half c density degraded (possible budget exhaustion)")
			require.InDelta(t, 41.0/180.0, frontInt, 0.045, "front half interval density out of expected range")
			require.InDelta(t, 41.0/180.0, backInt, 0.045, "back half interval density out of expected range")

			require.Less(t, math.Abs(frontC-backC), 0.12, "c density must remain uniform across 512 lines")
			require.Less(t, math.Abs(frontInt-backInt), 0.06, "interval density must remain uniform across 512 lines")
		})
	}
}

func TestWritePacketLockedCheckMarkAndExactRowSemantics(t *testing.T) {
	newDeterministicSession := func(t *testing.T, raw string) (*session, *mockWriteConn) {
		t.Helper()
		factory, err := newPaddingFactory([]byte(raw))
		require.NoError(t, err)
		var holder common.TypedValue[*paddingFactory]
		holder.Store(factory)
		conn := &mockWriteConn{}
		return &session{
			conn:        conn,
			padding:     &holder,
			sendPadding: factory.stop > 0,
		}, conn
	}

	t.Run("checkmark_stops_when_data_exhausted", func(t *testing.T) {
		s, conn := newDeterministicSession(t, "stop=3\n0=30-30\n1=100-100,c,200-200\n2=100-100")
		frame := buildTestPSHFrame(1, bytes.Repeat([]byte("a"), 13)) // 20 bytes total
		require.NoError(t, s.writePacketLocked(frame))

		// 命中行 1：首段 100 字节消耗完数据并补齐 73B waste；遇到 c 且 len(data)==0 立即停止，不发 200B waste
		require.Len(t, conn.writes, 1)
		require.Len(t, conn.writes[0], 100)
		payloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Equal(t, [][]byte{bytes.Repeat([]byte("a"), 13)}, payloads)
		require.Equal(t, 1, wasteCount)
	})

	t.Run("no_checkmark_emits_standalone_waste_record", func(t *testing.T) {
		s, conn := newDeterministicSession(t, "stop=3\n0=30-30\n1=100-100,200-200\n2=100-100")
		frame := buildTestPSHFrame(1, bytes.Repeat([]byte("b"), 13)) // 20 bytes total
		require.NoError(t, s.writePacketLocked(frame))

		// 无 c 标记：第 1 段写出 100B（数据+waste），第 2 段继续写出 7+200=207B 纯 waste 帧
		require.Len(t, conn.writes, 2)
		require.Len(t, conn.writes[0], 100)
		require.Len(t, conn.writes[1], frameOverhead+200)
		payloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Equal(t, [][]byte{bytes.Repeat([]byte("b"), 13)}, payloads)
		require.Equal(t, 2, wasteCount)
	})

	t.Run("remaining_not_exceeding_frame_overhead_skips_waste", func(t *testing.T) {
		s, conn := newDeterministicSession(t, "stop=3\n0=30-30\n1=27-27\n2=28-28")
		// 20B 帧写入目标 27B：remaining = 7 <= frameOverhead(7)，跳过 waste，直接写出 20B
		f1 := buildTestPSHFrame(1, bytes.Repeat([]byte("c"), 13))
		require.NoError(t, s.writePacketLocked(f1))
		require.Len(t, conn.writes, 1)
		require.Len(t, conn.writes[0], 20)

		// 20B 帧写入目标 28B：remaining = 8 > frameOverhead(7)，插入 7B 头 + 1B 零填充，共 28B
		f2 := buildTestPSHFrame(1, bytes.Repeat([]byte("d"), 13))
		require.NoError(t, s.writePacketLocked(f2))
		require.Len(t, conn.writes, 2)
		require.Len(t, conn.writes[1], 28)

		payloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Equal(t, [][]byte{bytes.Repeat([]byte("c"), 13), bytes.Repeat([]byte("d"), 13)}, payloads)
		require.Equal(t, 1, wasteCount)
	})

	t.Run("oversized_data_flushes_remainder", func(t *testing.T) {
		s, conn := newDeterministicSession(t, "stop=3\n0=30-30\n1=30-30,c,30-30\n2=30-30")
		payload := bytes.Repeat([]byte("x"), 93) // 100 bytes frame
		require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, payload)))

		require.Len(t, conn.writes, 3)
		require.Len(t, conn.writes[0], 30)
		require.Len(t, conn.writes[1], 30)
		require.Len(t, conn.writes[2], 40)

		payloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Equal(t, [][]byte{payload}, payloads)
		require.Zero(t, wasteCount)
	})

	t.Run("deterministic_loop4_executes_wrapped_row_immediately", func(t *testing.T) {
		// loop=4 时，[3, min(33, 3)] 唯一确定回绕至行 3 (240B)
		s, conn := newDeterministicSession(t, "loop=4\n0=30-30\n1=110-110\n2=160-160\n3=240-240")
		frame := buildTestPSHFrame(1, []byte("hello")) // 12B

		wantSizes := []int{110, 160, 240, 240, 240}
		wantCounts := []uint32{1, 2, 3, 3, 3}
		for i, wantSize := range wantSizes {
			require.NoError(t, s.writePacketLocked(frame))
			require.True(t, s.sendPadding)
			require.Equal(t, wantCounts[i], s.packetCount)
			require.Len(t, conn.writes[i], wantSize, "write %d did not apply expected row size", i)
		}
		payloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Len(t, payloads, len(wantSizes))
		require.Equal(t, len(wantSizes), wasteCount)
	})
}

func TestSessionWritePacketLockedPerpetualWrapAndWireIntegrity(t *testing.T) {
	newTestSession := func(t *testing.T, rawScheme []byte) (*session, *mockWriteConn, *common.TypedValue[*paddingFactory]) {
		t.Helper()
		factory, err := newPaddingFactory(rawScheme)
		require.NoError(t, err)
		var holder common.TypedValue[*paddingFactory]
		holder.Store(factory)
		conn := &mockWriteConn{}
		s := &session{
			conn:        conn,
			padding:     &holder,
			sendPadding: factory.stop > 0,
		}
		return s, conn, &holder
	}

	t.Run("perpetual_512_every_post_wrap_epoch_emits_padding", func(t *testing.T) {
		for _, mode := range []string{paddingModeAutoPerpetually, paddingModeAutoHTTPPerpetually} {
			t.Run(mode, func(t *testing.T) {
				s, conn, _ := newTestSession(t, []byte(mode))
				const totalWrites = 1600

				expectedPayloads := make([][]byte, totalWrites)
				var wrapTargets []uint32
				var epochOffsets []int
				epochOffsets = append(epochOffsets, 0)

				for i := 0; i < totalWrites; i++ {
					var payload []byte
					switch i % 3 {
					case 0:
						payload = []byte(fmt.Sprintf("s-%04d", i))
					case 1:
						payload = bytes.Repeat([]byte{byte(i & 0xff)}, 280)
					default:
						payload = bytes.Repeat([]byte{byte((i * 7) & 0xff)}, 1350)
					}
					expectedPayloads[i] = payload

					prevCount := s.packetCount
					if prevCount == perpetualPaddingLines-1 {
						epochOffsets = append(epochOffsets, conn.buf.Len())
					}

					require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, payload)))
					require.True(t, s.sendPadding, "perpetual session must never disable sendPadding")
					require.Less(t, s.packetCount, uint32(perpetualPaddingLines))

					if prevCount == perpetualPaddingLines-1 {
						require.GreaterOrEqual(t, s.packetCount, uint32(perpetualLoopMin))
						require.LessOrEqual(t, s.packetCount, uint32(perpetualLoopMax))
						wrapTargets = append(wrapTargets, s.packetCount)
					}
				}
				epochOffsets = append(epochOffsets, conn.buf.Len())
				require.GreaterOrEqual(t, len(wrapTargets), 3, "1600 writes must trigger at least 3 wraparounds")

				// 整条流端到端解帧完整性校验
				raw := conn.buf.Bytes()
				gotPayloads, _ := parseWireStream(t, raw, defaultPaddingLimit)
				require.Equal(t, expectedPayloads, gotPayloads)

				// 分段检验：包括每一次回绕后的 epoch，每个 epoch 均必须持续产生 commandWaste 填充帧
				for epoch := 0; epoch < len(epochOffsets)-1; epoch++ {
					segment := raw[epochOffsets[epoch]:epochOffsets[epoch+1]]
					_, segWaste := parseWireStream(t, segment, defaultPaddingLimit)
					require.Greater(t, segWaste, 50, "epoch %d (post-wrap) stopped emitting waste padding frames", epoch)
				}
			})
		}
	})

	t.Run("perpetual_wrap_target_is_dynamically_random", func(t *testing.T) {
		s, _, _ := newTestSession(t, []byte(paddingModeAutoPerpetually))
		seen := make(map[uint32]int)
		frame := buildTestPSHFrame(1, []byte("wrap-probe"))
		for i := 0; i < 120; i++ {
			s.packetCount = perpetualPaddingLines - 1
			require.NoError(t, s.writePacketLocked(frame))
			require.True(t, s.sendPadding)
			require.GreaterOrEqual(t, s.packetCount, uint32(perpetualLoopMin))
			require.LessOrEqual(t, s.packetCount, uint32(perpetualLoopMax))
			seen[s.packetCount]++
		}
		require.GreaterOrEqual(t, len(seen), 15, "wrap target must vary dynamically across [3, 33], got only %d distinct values", len(seen))
	})

	t.Run("finite_modes_stop_padding_at_stop", func(t *testing.T) {
		for _, mode := range []string{paddingModeAuto, paddingModeAutoHTTP} {
			t.Run(mode, func(t *testing.T) {
				s, conn, holder := newTestSession(t, []byte(mode))
				stop := int(holder.Load().stop)

				expected := make([][]byte, 0, stop+10)
				for i := 0; i < stop-1; i++ {
					payload := []byte(fmt.Sprintf("pre-%d", i))
					expected = append(expected, payload)
					require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, payload)))
					require.True(t, s.sendPadding)
				}

				triggerPayload := []byte("at-stop")
				expected = append(expected, triggerPayload)
				require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, triggerPayload)))
				require.False(t, s.sendPadding)

				writesBeforeRaw := len(conn.writes)
				for i := 0; i < 5; i++ {
					payload := []byte(fmt.Sprintf("raw-%d", i))
					expected = append(expected, payload)
					rawFrame := buildTestPSHFrame(1, payload)
					require.NoError(t, s.writePacketLocked(rawFrame))
					require.Equal(t, rawFrame, conn.writes[writesBeforeRaw+i], "post-stop writes must pass through unmodified")
				}

				gotPayloads, _ := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
				require.Equal(t, expected, gotPayloads)
			})
		}
	})

	t.Run("manual_short_and_sparse_loop_clamping", func(t *testing.T) {
		cases := []struct {
			name        string
			scheme      string
			wantMin     uint32
			wantMax     uint32
			wantVariety bool
		}{
			{
				name:        "loop_10",
				scheme:      "loop=10\n0=20-30\n1=40-60\n2=50-70\n3=60-80\n4=70-90\n5=80-100\n6=90-110\n7=100-120\n8=110-130\n9=120-140",
				wantMin:     3,
				wantMax:     9,
				wantVariety: true,
			},
			{
				name:        "loop_4",
				scheme:      "loop=4\n0=20-30\n1=40-60\n2=50-70\n3=60-80",
				wantMin:     3,
				wantMax:     3,
				wantVariety: false,
			},
			{
				name:        "loop_3",
				scheme:      "loop=3\n0=20-30\n1=40-60\n2=50-70",
				wantMin:     0,
				wantMax:     2,
				wantVariety: true,
			},
			{
				name:        "loop_2",
				scheme:      "loop=2\n0=20-30\n1=40-60",
				wantMin:     0,
				wantMax:     1,
				wantVariety: true,
			},
			{
				name:        "loop_1",
				scheme:      "loop=1\n0=40-60",
				wantMin:     0,
				wantMax:     0,
				wantVariety: false,
			},
			{
				name:        "sparse_loop_10",
				scheme:      "loop=10\n0=20-30\n5=100-150",
				wantMin:     3,
				wantMax:     9,
				wantVariety: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, conn, holder := newTestSession(t, []byte(tc.scheme))
				stop := holder.Load().stop

				const totalWrites = 120
				expected := make([][]byte, totalWrites)
				seenWrap := make(map[uint32]int)

				for i := 0; i < totalWrites; i++ {
					payload := []byte(fmt.Sprintf("%s-%03d", tc.name, i))
					expected[i] = payload
					prev := s.packetCount
					require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, payload)))
					require.True(t, s.sendPadding)
					require.Less(t, s.packetCount, stop)

					if prev+1 >= stop {
						require.GreaterOrEqual(t, s.packetCount, tc.wantMin)
						require.LessOrEqual(t, s.packetCount, tc.wantMax)
						seenWrap[s.packetCount]++
					}
				}
				require.NotEmpty(t, seenWrap)
				if tc.wantVariety {
					require.Greater(t, len(seenWrap), 1, "short loop wrap must select dynamically within [%d, %d]", tc.wantMin, tc.wantMax)
				}

				gotPayloads, wasteCount := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
				require.Equal(t, expected, gotPayloads)
				require.Greater(t, wasteCount, 0)
			})
		}
	})

	t.Run("mid_session_hot_swap_safety", func(t *testing.T) {
		s, conn, holder := newTestSession(t, []byte(paddingModeAutoPerpetually))
		s.packetCount = 400

		shortLoop, err := newPaddingFactory([]byte("loop=10\n0=20-30\n3=80-100\n4=80-100\n5=80-100\n6=80-100\n7=80-100\n8=80-100\n9=80-100"))
		require.NoError(t, err)
		holder.Store(shortLoop)

		p1 := []byte("after-swap-to-short-loop")
		require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, p1)))
		require.True(t, s.sendPadding)
		require.GreaterOrEqual(t, s.packetCount, uint32(3))
		require.LessOrEqual(t, s.packetCount, uint32(9))

		finiteFactory, err := newPaddingFactory([]byte("stop=4\n0=20-30\n1=40-50\n2=60-70\n3=80-90"))
		require.NoError(t, err)
		holder.Store(finiteFactory)
		s.packetCount = 4

		p2 := []byte("after-swap-to-finite")
		require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, p2)))
		require.False(t, s.sendPadding)

		offFactory, err := newPaddingFactory([]byte(paddingModeOff))
		require.NoError(t, err)
		holder.Store(offFactory)
		s.sendPadding = true

		p3 := []byte("after-swap-to-off")
		require.NoError(t, s.writePacketLocked(buildTestPSHFrame(1, p3)))
		require.False(t, s.sendPadding)

		gotPayloads, _ := parseWireStream(t, conn.buf.Bytes(), defaultPaddingLimit)
		require.Equal(t, [][]byte{p1, p2, p3}, gotPayloads)
	})
}

func TestClientAndServiceSymmetricPaddingRotation(t *testing.T) {
	assertFactoryMatchesMode := func(t *testing.T, mode string, f *paddingFactory) {
		t.Helper()
		switch mode {
		case paddingModeAuto:
			require.False(t, f.perpetual)
			require.GreaterOrEqual(t, f.stop, uint32(6))
			require.LessOrEqual(t, f.stop, uint32(10))
			require.Len(t, f.records[0], 1)
			require.LessOrEqual(t, f.records[0][0].maxSize, 58)
		case paddingModeAutoHTTP:
			require.False(t, f.perpetual)
			require.GreaterOrEqual(t, f.stop, uint32(6))
			require.LessOrEqual(t, f.stop, uint32(10))
			for p := uint32(0); p < f.stop; p++ {
				cCount, _, _ := countRowFeatures(f.records[p])
				require.LessOrEqual(t, cCount, 3)
			}
		case paddingModeAutoPerpetually:
			require.True(t, f.perpetual)
			require.Equal(t, uint32(perpetualPaddingLines), f.stop)
			require.Len(t, f.records[0], 1)
			require.LessOrEqual(t, f.records[0][0].maxSize, 58)
		case paddingModeAutoHTTPPerpetually:
			require.True(t, f.perpetual)
			require.Equal(t, uint32(perpetualPaddingLines), f.stop)
			for p := uint32(0); p < f.stop; p++ {
				cCount, _, _ := countRowFeatures(f.records[p])
				require.LessOrEqual(t, cCount, 3)
			}
		default:
			t.Fatalf("unexpected mode: %s", mode)
		}
	}

	autoModes := []string{
		paddingModeAuto,
		paddingModeAutoHTTP,
		paddingModeAutoPerpetually,
		paddingModeAutoHTTPPerpetually,
	}

	// 注：生产代码将自动轮换最小间隔固定为 time.Minute，此处分两部分覆盖：
	// 1) 构造器对全部 4 种自动模式及带空白配置字符串的初始化合法性与精确字段校验；
	// 2) autoPaddingLoop 定时热更新按原模式重建与 Close() 安全退出校验。
	for _, mode := range autoModes {
		t.Run("client_"+mode, func(t *testing.T) {
			client, err := NewClient(ClientOptions{
				Password:              "test-password",
				PaddingScheme:         []byte(" " + mode + "\n"),
				PaddingSchemeInterval: 30 * time.Second,
				Logger:                logger.NOP(),
			})
			require.NoError(t, err)

			initial := client.padding.Load()
			assertFactoryMatchesMode(t, mode, initial)

			done := make(chan struct{})
			go func() {
				defer close(done)
				client.autoPaddingLoop(15*time.Millisecond, mode)
			}()

			var rotated *paddingFactory
			require.Eventually(t, func() bool {
				cur := client.padding.Load()
				if cur != initial && !bytes.Equal(cur.rawScheme, initial.rawScheme) {
					rotated = cur
					return true
				}
				return false
			}, 2*time.Second, 5*time.Millisecond, "client autoPaddingLoop failed to rotate scheme for mode %s", mode)

			assertFactoryMatchesMode(t, mode, rotated)
			require.NoError(t, client.Close())

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("client autoPaddingLoop did not terminate on Close")
			}
		})

		t.Run("service_"+mode, func(t *testing.T) {
			service, err := NewMultiService[string](ServiceOptions{
				PaddingScheme:         []byte(" " + mode + "\n"),
				PaddingSchemeInterval: 30 * time.Second,
				Logger:                logger.NOP(),
			})
			require.NoError(t, err)

			initial := service.padding.Load()
			assertFactoryMatchesMode(t, mode, initial)

			done := make(chan struct{})
			go func() {
				defer close(done)
				service.autoPaddingLoop(15*time.Millisecond, mode)
			}()

			var rotated *paddingFactory
			require.Eventually(t, func() bool {
				cur := service.padding.Load()
				if cur != initial && !bytes.Equal(cur.rawScheme, initial.rawScheme) {
					rotated = cur
					return true
				}
				return false
			}, 2*time.Second, 5*time.Millisecond, "service autoPaddingLoop failed to rotate scheme for mode %s", mode)

			assertFactoryMatchesMode(t, mode, rotated)
			require.NoError(t, service.Close())

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("service autoPaddingLoop did not terminate on Close")
			}
		})
	}

	t.Run("non_auto_modes_preserve_static_factory", func(t *testing.T) {
		manualLoop := []byte("loop=6\n0=30-40\n1=100-200\n2=200-300\n3=300-400\n4=400-500\n5=500-600")
		for _, tc := range []struct {
			name          string
			raw           []byte
			wantStop      uint32
			wantPerpetual bool
		}{
			{"off", []byte("off"), 0, false},
			{"manual_loop", manualLoop, 6, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				client, err := NewClient(ClientOptions{
					Password:              "test-password",
					PaddingScheme:         tc.raw,
					PaddingSchemeInterval: time.Minute,
					Logger:                logger.NOP(),
				})
				require.NoError(t, err)
				t.Cleanup(func() { _ = client.Close() })
				cf := client.padding.Load()
				require.Equal(t, tc.wantStop, cf.stop)
				require.Equal(t, tc.wantPerpetual, cf.perpetual)

				service, err := NewMultiService[string](ServiceOptions{
					PaddingScheme:         tc.raw,
					PaddingSchemeInterval: time.Minute,
					Logger:                logger.NOP(),
				})
				require.NoError(t, err)
				t.Cleanup(func() { _ = service.Close() })
				sf := service.padding.Load()
				require.Equal(t, tc.wantStop, sf.stop)
				require.Equal(t, tc.wantPerpetual, sf.perpetual)
			})
		}
	})
}

func TestServiceUpdatePaddingScheme(t *testing.T) {
	service, err := NewMultiService[string](ServiceOptions{
		PaddingScheme: []byte("off"),
		Logger:        logger.NOP(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.Close() })

	require.Equal(t, uint32(0), service.padding.Load().stop)

	// 更新至永续模式
	require.NoError(t, service.UpdatePaddingScheme([]byte(paddingModeAutoHTTPPerpetually)))
	afterPerp := service.padding.Load()
	require.True(t, afterPerp.perpetual)
	require.Equal(t, uint32(perpetualPaddingLines), afterPerp.stop)

	// 传入非法规则必须报错且不得覆盖原有生效的 padding 工厂
	require.ErrorIs(t, service.UpdatePaddingScheme([]byte("loop=0\n0=30-30")), ErrPaddingScheme)
	require.Same(t, afterPerp, service.padding.Load())
	require.ErrorIs(t, service.UpdatePaddingScheme([]byte("stop=4\nloop=4\n0=30-30")), ErrPaddingScheme)
	require.Same(t, afterPerp, service.padding.Load())

	// 更新至手动 loop 模式
	require.NoError(t, service.UpdatePaddingScheme([]byte("loop=5\n0=30-30\n1=100-150\n2=150-200\n3=200-250\n4=250-300")))
	afterManual := service.padding.Load()
	require.True(t, afterManual.perpetual)
	require.Equal(t, uint32(5), afterManual.stop)

	// 更新回 off
	require.NoError(t, service.UpdatePaddingScheme([]byte(paddingModeOff)))
	require.False(t, service.padding.Load().perpetual)
	require.Equal(t, uint32(0), service.padding.Load().stop)
}