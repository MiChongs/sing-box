// Command build_libbox builds the fork's standalone Android sing-box binary
// (android-bin). The libbox AAR, Apple framework and Windows NuGet package
// are built with sing-ffi through `make lib_android|lib_apple|lib_windows`.
package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sagernet/sing-box/cmd/internal/build_shared"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

var (
	debugEnabled    bool
	target          string
	platform        string
	extraTags       string
	versionOverride string
)

func init() {
	flag.BoolVar(&debugEnabled, "debug", false, "enable debug")
	flag.StringVar(&target, "target", "android-bin", "target platform")
	flag.StringVar(&platform, "platform", "", "specify platform")
	flag.StringVar(&extraTags, "tags", "", "additional comma separated build tags for android-bin")
	flag.StringVar(&versionOverride, "version", "", "version of the android-bin binary instead of git describe")
}

func main() {
	flag.Parse()

	switch target {
	case "android-bin":
		buildAndroidBinary()
	case "android", "apple":
		log.Fatal("target ", target, " is built with sing-ffi: use make lib_android or make lib_apple")
	default:
		log.Fatal("unknown target: ", target)
	}
}

var (
	debugFlags []string
	debugTags  []string
)

func init() {
	currentTag, err := build_shared.ReadTag()
	if err != nil {
		currentTag = "unknown"
	}
	debugFlags = append(debugFlags, "-ldflags", build_shared.LinkerFlags(currentTag, true))
	debugTags = append(debugTags, "debug")
}

type androidArch struct {
	goArch string
	clang  string
	abi    string
}

var androidArchList = []androidArch{
	{"arm64", "aarch64-linux-android", "arm64-v8a"},
	{"arm", "armv7a-linux-androideabi", "armeabi-v7a"},
	{"amd64", "x86_64-linux-android", "x86_64"},
	{"386", "i686-linux-android", "x86"},
}

func buildAndroidBinary() {
	build_shared.FindSDK()

	ndkPath := os.Getenv("ANDROID_NDK_HOME")
	hostOS := "linux"
	switch runtime.GOOS {
	case "windows":
		hostOS = "windows"
	case "darwin":
		hostOS = "darwin"
	}
	ndkBin := filepath.Join(ndkPath, "toolchains", "llvm", "prebuilt", hostOS+"-x86_64", "bin")

	// Create empty stub archives for libraries that exist on standard Linux
	// but are built into Android's bionic libc (pthread, rt, resolv).
	// Go's linker and CGO dependencies (e.g. cronet-go) unconditionally
	// link against these. This is the standard workaround for Android CGO.
	stubDir, err := os.MkdirTemp("", "android-bionic-stubs")
	if err != nil {
		log.Fatal(E.Cause(err, "create stub directory"))
	}
	defer os.RemoveAll(stubDir)

	arTool := filepath.Join(ndkBin, "llvm-ar")
	if runtime.GOOS == "windows" {
		arTool += ".exe"
	}
	for _, libName := range []string{"libpthread.a", "librt.a", "libresolv.a"} {
		stubLib := filepath.Join(stubDir, libName)
		arCmd := exec.Command(arTool, "cr", stubLib)
		arCmd.Stderr = os.Stderr
		if err = arCmd.Run(); err != nil {
			log.Fatal(E.Cause(err, "create "+libName+" stub"))
		}
	}

	androidAPI := "24"
	// Use the release tags from release/DEFAULT_BUILD_TAGS_OTHERS. The Android CLI
	// leaves out the naive outbound (libcronet) and netgo unless requested.
	defaultTagsBytes, readErr := os.ReadFile("release/DEFAULT_BUILD_TAGS_OTHERS")
	if readErr != nil {
		log.Fatal(E.Cause(readErr, "read release/DEFAULT_BUILD_TAGS_OTHERS"))
	}
	tags := strings.Split(strings.TrimSpace(string(defaultTagsBytes)), ",")
	tags = append(tags, "with_xhttp")
	if extraTags != "" {
		tags = append(tags, strings.Split(extraTags, ",")...)
	}
	// deduplicate
	seen := make(map[string]bool)
	deduped := tags[:0]
	for _, t := range tags {
		if t != "" && !seen[t] {
			seen[t] = true
			deduped = append(deduped, t)
		}
	}
	tags = deduped
	if debugEnabled {
		tags = append(tags, debugTags...)
	}

	var archList []androidArch
	if platform != "" {
		// e.g. platform = "android/arm64"
		parts := strings.Split(platform, "/")
		goarch := parts[len(parts)-1]
		for _, arch := range androidArchList {
			if arch.goArch == goarch {
				archList = append(archList, arch)
				break
			}
		}
		if len(archList) == 0 {
			log.Fatal("unsupported platform: ", platform)
		}
	} else {
		archList = androidArchList
	}

	for _, arch := range archList {
		outputName := "sing-box-android-" + arch.abi
		log.Info("building ", outputName, " (GOARCH=", arch.goArch, ", tags=", strings.Join(tags, ","), ")")

		cc := filepath.Join(ndkBin, arch.clang+androidAPI+"-clang")
		cxx := filepath.Join(ndkBin, arch.clang+androidAPI+"-clang++")
		if runtime.GOOS == "windows" {
			// Linking libcronet can exceed cmd.exe's command line limit.
			// Pass the NDK wrapper's target directly to the compiler.
			targetFlag := " --target=" + arch.clang + androidAPI
			cc = `"` + filepath.Join(ndkBin, "clang.exe") + `"` + targetFlag
			cxx = `"` + filepath.Join(ndkBin, "clang++.exe") + `"` + targetFlag
		}

		args := []string{
			"build",
			"-buildmode=pie",
			"-v",
			"-trimpath",
			"-buildvcs=false",
		}
		// Use debugFlags (no -s -w strip) for full binary; sharedFlags strips symbols
		if versionOverride != "" {
			args = append(args, "-ldflags", build_shared.LinkerFlags(versionOverride, true))
		} else {
			args = append(args, debugFlags...)
		}
		args = append(args, "-tags", strings.Join(tags, ","))
		args = append(args, "-o", outputName)
		args = append(args, "./cmd/sing-box")

		command := exec.Command("go", args...)
		command.Env = append(os.Environ(),
			"CGO_ENABLED=1",
			"GOOS=android",
			"GOARCH="+arch.goArch,
			"CC="+cc,
			"CXX="+cxx,
			"CGO_LDFLAGS=-L"+stubDir,
		)
		if arch.goArch == "arm" {
			command.Env = append(command.Env, "GOARM=7")
		}
		command.Stdout = os.Stdout
		command.Stderr = os.Stderr
		if err = command.Run(); err != nil {
			log.Fatal(E.Cause(err, "build "+outputName))
		}
		log.Info("built ", outputName)
	}
}
