package bufio

import (
	"runtime"
	"sync"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const maxSpliceSize = 1 << 20

// splicePipe is a pipe that moves data between two sockets without copying it.
// Creating one costs five system calls and memory for maxSpliceSize worth of
// page references, more than all the rest of relaying a short connection, so
// they are kept for the next one.
type splicePipe struct {
	reader   int
	writer   int
	buffered int
}

// splicePipePool gives unused pipes up to the garbage collector, which closes
// them.
var splicePipePool sync.Pool

func getSplicePipe() (*splicePipe, error) {
	if pipe, loaded := splicePipePool.Get().(*splicePipe); loaded {
		return pipe, nil
	}
	var pipeFDs [2]int
	err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	_, _ = unix.FcntlInt(uintptr(pipeFDs[0]), unix.F_SETPIPE_SZ, maxSpliceSize)
	pipe := &splicePipe{reader: pipeFDs[0], writer: pipeFDs[1]}
	runtime.SetFinalizer(pipe, (*splicePipe).close)
	return pipe, nil
}

// putSplicePipe takes back a pipe that is no longer used, which may be nil. One
// that still holds data of a failed connection is closed.
func putSplicePipe(pipe *splicePipe) {
	if pipe == nil {
		return
	}
	if pipe.buffered != 0 {
		runtime.SetFinalizer(pipe, nil)
		pipe.close()
		return
	}
	splicePipePool.Put(pipe)
}

func (p *splicePipe) close() {
	_ = unix.Close(p.reader)
	_ = unix.Close(p.writer)
}

func splice(source syscall.RawConn, sourceReader N.SyscallReader, destination syscall.RawConn, destinationWriter N.SyscallWriter, readCounters []N.CountFunc, writeCounters []N.CountFunc) (handed bool, n int64, err error) {
	handed = true
	pipe, err := getSplicePipe()
	if err != nil {
		return
	}
	defer func() { putSplicePipe(pipe) }()
	var (
		readN        int
		readErr      error
		writeSize    int
		writeErr     error
		notFirstTime bool
	)
	readFunc := func(fd uintptr) (done bool) {
		if pipe == nil {
			pipe, readErr = getSplicePipe()
			if readErr != nil {
				return true
			}
		}
		p0, p1 := unix.Splice(int(fd), nil, pipe.writer, nil, maxSpliceSize, unix.SPLICE_F_NONBLOCK)
		readN = int(p0)
		readErr = p1
		if readErr == unix.EAGAIN {
			// A connection that waits for data has no use for its pipe, and
			// most connections are waiting.
			putSplicePipe(pipe)
			pipe = nil
			return false
		}
		if readN > 0 {
			pipe.buffered += readN
		}
		return true
	}
	writeFunc := func(fd uintptr) (done bool) {
		for writeSize > 0 {
			p0, p1 := unix.Splice(pipe.reader, nil, int(fd), nil, writeSize, unix.SPLICE_F_NONBLOCK|unix.SPLICE_F_MOVE)
			writeN := int(p0)
			writeErr = p1
			if writeErr != nil {
				return writeErr != unix.EAGAIN
			}
			writeSize -= writeN
			pipe.buffered -= writeN
		}
		return true
	}
	for {
		err = source.Read(readFunc)
		if readErr != nil {
			err = readErr
		}
		if err != nil {
			if sourceReader != nil {
				newBuffer, newErr := sourceReader.HandleSyscallReadError(err)
				if newErr != nil {
					err = newErr
				} else {
					err = nil
					if len(newBuffer) > 0 {
						if pipe == nil {
							pipe, err = getSplicePipe()
							if err != nil {
								return
							}
						}
						readN, readErr = unix.Write(pipe.writer, newBuffer)
						if readErr != nil {
							err = E.Cause(err, "write handled data")
						} else {
							pipe.buffered += readN
						}
					}
				}
			} else if !notFirstTime && E.IsMulti(err, unix.EINVAL, unix.ENOSYS) {
				handed = false
				return
			}
			err = E.Cause(err, "splice read")
			return
		}
		if readN == 0 {
			return
		}
		for _, readCounter := range readCounters {
			readCounter(int64(readN))
		}
		writeSize = readN
		err = destination.Write(writeFunc)
		if writeErr != nil {
			err = writeErr
		}
		written := int64(readN - writeSize)
		if written > 0 {
			n += written
			for _, writeCounter := range writeCounters {
				writeCounter(written)
			}
		}
		if err != nil {
			err = E.Cause(err, "splice write")
			return
		}
		notFirstTime = true
	}
}
