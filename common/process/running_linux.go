package process

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sagernet/sing/common"
)

func FindRunning(paths []string) ([]string, error) {
	dir, err := os.Open(pathProc)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	running := make(map[string]bool)
	for _, name := range names {
		_, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		processPath, err := os.Readlink(filepath.Join(pathProc, name, "exe"))
		if err == nil {
			running[strings.TrimSuffix(processPath, " (deleted)")] = true
		}
	}
	return common.Filter(paths, func(it string) bool { return running[it] }), nil
}
