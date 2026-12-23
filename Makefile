PLATFORM_TARGETS := \
	build_linux_amd64 build_linux_386 build_linux_arm64 \
	build_linux_armv7 build_linux_armv6 build_linux_mipsle \
	build_windows_amd64 build_windows_386 build_windows_arm64 \
	build_darwin_amd64 build_darwin_arm64 \
	build_freebsd_amd64 build_freebsd_arm64

.PHONY: build run test test_race_amd64 bench vet update build_all build_release $(PLATFORM_TARGETS)
.NOTPARALLEL: build_all build_release

build:
	go build -ldflags="-s -w" -trimpath

run:
	go run .

test:
	go test ./... -timeout 15s

test_race_amd64:
	CGO_ENABLED=1 GOARCH=amd64 go test ./... -race -timeout 15s

bench:
	go test ./... -run '^$$' -bench . -benchmem

vet:
	go vet ./...

update:
	go get -u
	go mod tidy

define BUILD_BIN
build_$(1):
	CGO_ENABLED=0 GOOS=$(2) GOARCH=$(3) GOARM=$(4) go build -ldflags="-s -w" -trimpath -o $(5)
endef

$(eval $(call BUILD_BIN,linux_amd64,linux,amd64,,pnproxy_linux_amd64))
$(eval $(call BUILD_BIN,linux_386,linux,386,,pnproxy_linux_i386))
$(eval $(call BUILD_BIN,linux_arm64,linux,arm64,,pnproxy_linux_arm64))
$(eval $(call BUILD_BIN,linux_armv7,linux,arm,7,pnproxy_linux_arm))
$(eval $(call BUILD_BIN,linux_armv6,linux,arm,6,pnproxy_linux_armv6))
$(eval $(call BUILD_BIN,linux_mipsle,linux,mipsle,,pnproxy_linux_mipsel))

$(eval $(call BUILD_BIN,windows_amd64,windows,amd64,,pnproxy_windows_amd64.exe))
$(eval $(call BUILD_BIN,windows_386,windows,386,,pnproxy_windows_386.exe))
$(eval $(call BUILD_BIN,windows_arm64,windows,arm64,,pnproxy_windows_arm64.exe))

$(eval $(call BUILD_BIN,darwin_amd64,darwin,amd64,,pnproxy_mac_amd64))
$(eval $(call BUILD_BIN,darwin_arm64,darwin,arm64,,pnproxy_mac_arm64))
$(eval $(call BUILD_BIN,freebsd_amd64,freebsd,amd64,,pnproxy_freebsd_amd64))
$(eval $(call BUILD_BIN,freebsd_arm64,freebsd,arm64,,pnproxy_freebsd_arm64))

build_all: $(PLATFORM_TARGETS)

# Pack release binaries.
build_release: build_all
	upx pnproxy_linux_amd64 pnproxy_linux_i386 pnproxy_linux_arm64 pnproxy_linux_arm pnproxy_linux_armv6 pnproxy_linux_mipsel

	zip -9 --move pnproxy_win64.zip pnproxy_windows_amd64.exe
	zip -9 --move pnproxy_win32.zip pnproxy_windows_386.exe
	zip -9 --move pnproxy_win_arm64.zip pnproxy_windows_arm64.exe
	zip -9 --move pnproxy_mac_amd64.zip pnproxy_mac_amd64
	zip -9 --move pnproxy_mac_arm64.zip pnproxy_mac_arm64
