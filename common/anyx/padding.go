package anyx

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strconv"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	paddingCheckMark      = -1
	maxPaddingSize        = 1 << 20
	perpetualPaddingLines = 512
	perpetualLoopMin      = 3
	perpetualLoopMax      = 33
)

const (
	paddingModeOff                 = "off"
	paddingModeAuto                = "auto"
	paddingModeAutoHTTP            = "auto_http"
	paddingModeAutoPerpetually     = "auto_perpetually"
	paddingModeAutoHTTPPerpetually = "auto_http_perpetually"
)

var DefaultPaddingScheme = []byte(`stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`)

type paddingRange struct {
	minSize int
	maxSize int
}

type paddingFactory struct {
	rawScheme []byte
	md5Sum    string
	stop      uint32
	perpetual bool
	records   map[uint32][]paddingRange
}

func newPaddingFactory(rawScheme []byte) (*paddingFactory, error) {
	trimmed := strings.TrimSpace(string(rawScheme))
	switch trimmed {
	case paddingModeOff:
		return &paddingFactory{
			rawScheme: []byte(paddingModeOff),
			md5Sum:    paddingModeOff,
			stop:      0,
			records:   make(map[uint32][]paddingRange),
		}, nil
	case paddingModeAuto:
		rawScheme = GenerateRandomPaddingScheme(false, false)
	case paddingModeAutoHTTP:
		rawScheme = GenerateRandomPaddingScheme(true, false)
	case paddingModeAutoPerpetually:
		rawScheme = GenerateRandomPaddingScheme(false, true)
	case paddingModeAutoHTTPPerpetually:
		rawScheme = GenerateRandomPaddingScheme(true, true)
	}
	scheme := parseSettings(rawScheme)
	if len(scheme) == 0 {
		return nil, ErrPaddingScheme
	}
	var (
		stop      int
		perpetual bool
	)
	loopValue, hasLoop := scheme["loop"]
	stopValue, hasStop := scheme["stop"]
	switch {
	case hasLoop && hasStop:
		return nil, E.Extend(ErrPaddingScheme, "cannot specify both stop and loop")
	case hasLoop:
		parsedLoop, err := strconv.Atoi(loopValue)
		if err != nil {
			return nil, E.Extend(ErrPaddingScheme, "parse loop: ", err)
		}
		if parsedLoop <= 0 {
			return nil, E.Extend(ErrPaddingScheme, "invalid loop: ", parsedLoop)
		}
		stop = parsedLoop
		perpetual = true
	case hasStop:
		parsedStop, err := strconv.Atoi(stopValue)
		if err != nil {
			return nil, E.Extend(ErrPaddingScheme, "parse stop: ", err)
		}
		if parsedStop < 0 {
			return nil, E.Extend(ErrPaddingScheme, "invalid stop: ", parsedStop)
		}
		stop = parsedStop
	default:
		return nil, E.Extend(ErrPaddingScheme, "missing stop or loop")
	}
	sum := md5.Sum(rawScheme)
	factory := &paddingFactory{
		rawScheme: rawScheme,
		md5Sum:    hex.EncodeToString(sum[:]),
		stop:      uint32(stop),
		perpetual: perpetual,
		records:   make(map[uint32][]paddingRange),
	}
	for key, value := range scheme {
		packet, parseErr := strconv.ParseUint(key, 10, 32)
		if parseErr != nil || strconv.FormatUint(packet, 10) != key {
			continue
		}
		var ranges []paddingRange
		for item := range strings.SplitSeq(value, ",") {
			if item == "c" {
				ranges = append(ranges, paddingRange{minSize: paddingCheckMark})
				continue
			}
			minText, maxText, found := strings.Cut(item, "-")
			if !found {
				continue
			}
			minSize, minErr := strconv.Atoi(minText)
			if minErr != nil {
				continue
			}
			maxSize, maxErr := strconv.Atoi(maxText)
			if maxErr != nil {
				continue
			}
			if minSize > maxSize {
				minSize, maxSize = maxSize, minSize
			}
			if minSize <= 0 || maxSize > maxPaddingSize {
				continue
			}
			ranges = append(ranges, paddingRange{minSize: minSize, maxSize: maxSize})
		}
		if len(ranges) > 0 {
			factory.records[uint32(packet)] = ranges
		}
	}
	return factory, nil
}

func (f *paddingFactory) GenerateRecordPayloadSizes(packet uint32) []int {
	ranges := f.records[packet]
	if len(ranges) == 0 {
		return nil
	}
	sizes := make([]int, 0, len(ranges))
	for _, item := range ranges {
		switch {
		case item.minSize == paddingCheckMark:
			sizes = append(sizes, paddingCheckMark)
		case item.maxSize > item.minSize:
			offset := common.Must1(rand.Int(rand.Reader, big.NewInt(int64(item.maxSize-item.minSize))))
			sizes = append(sizes, item.minSize+int(offset.Int64()))
		default:
			sizes = append(sizes, item.minSize)
		}
	}
	return sizes
}

func (f *paddingFactory) GenerateHandshakePaddingSize() int {
	sizes := f.GenerateRecordPayloadSizes(0)
	if len(sizes) == 0 || sizes[0] < 0 {
		return 0
	}
	return sizes[0]
}

type fastRand struct {
	state uint64
}

func newFastRand() fastRand {
	var seed [8]byte
	_, err := rand.Read(seed[:])
	s := binary.LittleEndian.Uint64(seed[:])
	if err != nil || s == 0 {
		s = 0x853c49e6748fea9b
	}
	return fastRand{state: s}
}

func (r *fastRand) next() uint64 {
	r.state ^= r.state >> 12
	r.state ^= r.state << 25
	r.state ^= r.state >> 27
	return r.state * 0x2545F4914F6CDD1D
}

func (r *fastRand) intBetween(min, max int) int {
	if min >= max {
		return min
	}
	return min + int(r.next()%uint64(max-min+1))
}

func (r *fastRand) scope(min, max int) (int, int) {
	start := r.intBetween(min, max)
	lowEnd := (start + max) / 2
	highEnd := max + (max-min)/2
	if lowEnd > highEnd {
		highEnd = lowEnd
	}
	end := r.intBetween(lowEnd, highEnd)
	return start, end
}

var mainCategories = [3][2]int{
	{100, 200}, // Small
	{300, 400}, // Medium
	{500, 900}, // Large
}

func appendScopeStr(buf []byte, start, end int) []byte {
	buf = strconv.AppendInt(buf, int64(start), 10)
	buf = append(buf, '-')
	return strconv.AppendInt(buf, int64(end), 10)
}

func GenerateRandomPaddingScheme(httpMode bool, perpetual bool) []byte {
	r := newFastRand()

	var totalLines int
	if perpetual {
		totalLines = perpetualPaddingLines
	} else {
		totalLines = r.intBetween(6, 10)
	}

	bufCap := 384
	if perpetual {
		bufCap = totalLines * 48
	}
	buf := make([]byte, 0, bufCap)

	if perpetual {
		buf = append(buf, "loop="...)
	} else {
		buf = append(buf, "stop="...)
	}
	buf = strconv.AppendInt(buf, int64(totalLines), 10)
	buf = append(buf, '\n')

	startPacket := 0
	burstIdx := -1
	if !httpMode {
		s0, e0 := r.scope(34, 50)
		buf = append(buf, "0="...)
		buf = appendScopeStr(buf, s0, e0)
		buf = append(buf, '\n')

		s1, e1 := r.scope(100, 250)
		buf = append(buf, "1="...)
		buf = appendScopeStr(buf, s1, e1)
		buf = append(buf, '\n')

		startPacket = 2
	}

	dataPackets := totalLines - startPacket
	if !httpMode && dataPackets > 0 {
		burstIdx = r.intBetween(0, min(3, dataPackets-1))
	}

	intervalGenerated := false

	for p := 0; p < dataPackets; p++ {
		packetNum := startPacket + p
		buf = strconv.AppendInt(buf, int64(packetNum), 10)
		buf = append(buf, '=')

		var unitCount int
		if p == burstIdx {
			unitCount = r.intBetween(4, 6)
		} else {
			unitCount = r.sampleUnitCount()
		}

		for u := 0; u < unitCount; u++ {
			// 前置 interval 判定 (5% 概率)
			if r.intBetween(1, 100) <= 5 {
				intervalGenerated = true
				si, ei := r.scope(10, 30)
				buf = appendScopeStr(buf, si, ei)
				buf = append(buf, ',')
			}

			// Main 载荷范围
			sizeCategory := r.intBetween(0, 2)
			sm, em := r.scope(mainCategories[sizeCategory][0], mainCategories[sizeCategory][1])
			buf = appendScopeStr(buf, sm, em)

			// 单元间或后置 interval 判定 (5% 概率)
			if r.intBetween(1, 100) <= 5 {
				intervalGenerated = true
				buf = append(buf, ',')
				si, ei := r.scope(10, 30)
				buf = appendScopeStr(buf, si, ei)
			}

			// 单元切分标记
			if u < unitCount-1 {
				buf = append(buf, ",c,"...)
			}
		}

		// 末尾 interval 判定 (5% 概率)
		if r.intBetween(1, 100) <= 5 {
			intervalGenerated = true
			buf = append(buf, ',')
			si, ei := r.scope(10, 30)
			buf = appendScopeStr(buf, si, ei)
		}

		if p < dataPackets-1 {
			buf = append(buf, '\n')
		}
	}

	// 确定性保底：若全流程未随机命中 interval，强制追加到末尾，消除递归与重试开销
	if !intervalGenerated && dataPackets > 0 {
		si, ei := r.scope(10, 30)
		buf = append(buf, ',')
		buf = appendScopeStr(buf, si, ei)
	}

	return buf
}

func isAutoPaddingMode(mode string) bool {
	switch mode {
	case paddingModeAuto, paddingModeAutoHTTP, paddingModeAutoPerpetually, paddingModeAutoHTTPPerpetually:
		return true
	default:
		return false
	}
}

func (r *fastRand) sampleUnitCount() int {
	slot := r.intBetween(0, 8)
	switch {
	case slot < 5:
		return 1
	case slot == 5:
		return 2
	default:
		return r.intBetween(2, 4)
	}
}