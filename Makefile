.DEFAULT_GOAL := macos
.PHONY: macos dmg win apk xcframework ios ios-sim ios-proj all test clean release

GIT_VERSION  := $(shell git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' --dirty 2>/dev/null)
VERSION      ?= $(or $(patsubst v%,%,$(GIT_VERSION)),0.0.0-dev)
VER_CLEAN    := $(patsubst v%,%,$(VERSION))
VERSION_CODE ?= $(shell printf '%s' '$(VER_CLEAN)' | awk -F'[.-]' '{ c = $$1*1000000 + $$2*1000 + $$3; v = c > 0 ? c : 1; print v }')
MAC_ARCH     ?= $(shell go env GOARCH)
MAC_DMG      := edgeway.dmg
MAC_ICON_SRC := app/macos/icon.png
WIN_ARCH     ?= amd64
LDFLAGS      ?= -s -w

# Android build configuration (evaluated lazily so macos/win/test don't need Android SDK)
MIN_SDK         := 26
TARGET_SDK      := 36
ANDROID_TARGETS ?= android/arm64
AAR          := app/libs/edgeway.aar
APP_OUT      := app/build
APK          := app/edgeway.apk

ANDROID_SDK   = $(or $(ANDROID_HOME),$(ANDROID_SDK_ROOT),$(HOME)/Library/Android/sdk)
BT_VER        = $(shell ls -1 "$(ANDROID_SDK)/build-tools" 2>/dev/null | sort -V | tail -1)
PLAT_VER      = $(shell ls -1 "$(ANDROID_SDK)/platforms" 2>/dev/null | grep -E '^android-[0-9.]+$$' | sort -V | tail -1)
BT            = $(ANDROID_SDK)/build-tools/$(BT_VER)
ANDROID_JAR   = $(ANDROID_SDK)/platforms/$(PLAT_VER)/android.jar
GOPATH_BIN    = $(shell go env GOPATH)/bin
JAVA_DIR      = $(shell if command -v javac >/dev/null 2>&1; then dirname "$$(command -v javac)"; elif [ -x "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin/javac" ]; then echo "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin"; elif [ -x "/Applications/Android Studio.app/Contents/jre/Contents/Home/bin/javac" ]; then echo "/Applications/Android Studio.app/Contents/jre/Contents/Home/bin"; fi)
APK_PATH      = $(GOPATH_BIN)$(if $(JAVA_DIR),:$(JAVA_DIR)):$(PATH)

-include .android-sign.mk
ANDROID_KEYSTORE      := $(if $(ANDROID_KEYSTORE),$(ANDROID_KEYSTORE),$(if $(ANDROID_DEBUG_KEYSTORE),$(ANDROID_DEBUG_KEYSTORE),$(HOME)/.android/debug.keystore))
ANDROID_KEYSTORE_PASS := $(if $(ANDROID_KEYSTORE_PASS),$(ANDROID_KEYSTORE_PASS),android)
ANDROID_KEY_ALIAS     := $(if $(ANDROID_KEY_ALIAS),$(ANDROID_KEY_ALIAS),androiddebugkey)
ANDROID_KEY_PASS      := $(if $(ANDROID_KEY_PASS),$(ANDROID_KEY_PASS),$(ANDROID_KEYSTORE_PASS))

GO_APP_SRCS := $(filter-out %_test.go,$(wildcard *.go mobile/*.go)) $(wildcard web/*.html) go.mod go.sum
JAVA_SRCS   := $(wildcard app/src/v/edgeway/*.java)
RES_SRCS    := $(shell find app/res -type f 2>/dev/null)

# iOS build configuration (requires macOS + Xcode + gomobile)
IOS_MIN_VER     := 15.0
IOS_TARGETS     ?= ios,iossimulator
IOS_XCFRAMEWORK := ios/Frameworks/Edgeway.xcframework
IOS_PROJECT     := ios/Edgeway.xcodeproj
IOS_BUILD       := ios/build

macos:
	@echo "==> Building edgeway (v$(VER_CLEAN))"
	@GOOS=darwin GOARCH=$(MAC_ARCH) go build -trimpath \
		-ldflags="$(LDFLAGS) -X main.version=$(VER_CLEAN)" \
		-o edgeway ./cmd

dmg: macos
	@set -e; \
	ver="$(VER_CLEAN)"; \
	code="$(VERSION_CODE)"; \
	echo "==> Packaging $(MAC_DMG) (v$$ver, $(MAC_ARCH))"; \
	dmg_root="$(APP_OUT)/dmg"; \
	stage="$$dmg_root/stage"; \
	app="$$stage/edgeway.app"; \
	rm -rf "$$dmg_root" "$(MAC_DMG)"; \
	mkdir -p "$$app/Contents/MacOS" "$$app/Contents/Resources"; \
	cp edgeway "$$app/Contents/MacOS/edgeway"; \
	chmod 755 "$$app/Contents/MacOS/edgeway"; \
	if [ -f "$(MAC_ICON_SRC)" ]; then \
		sips -s format icns "$(MAC_ICON_SRC)" --out "$$app/Contents/Resources/AppIcon.icns" >/dev/null; \
	fi; \
	printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0">' \
		'<dict>' \
		'  <key>CFBundleDevelopmentRegion</key><string>en</string>' \
		'  <key>CFBundleDisplayName</key><string>edgeway</string>' \
		'  <key>CFBundleExecutable</key><string>edgeway</string>' \
		'  <key>CFBundleIconFile</key><string>AppIcon</string>' \
		'  <key>CFBundleIdentifier</key><string>v.edgeway</string>' \
		'  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>' \
		'  <key>CFBundleName</key><string>edgeway</string>' \
		'  <key>CFBundlePackageType</key><string>APPL</string>' \
		'  <key>CFBundleShortVersionString</key><string>'"$$ver"'</string>' \
		'  <key>CFBundleVersion</key><string>'"$$code"'</string>' \
		'  <key>LSMinimumSystemVersion</key><string>11.0</string>' \
		'  <key>LSUIElement</key><true/>' \
		'  <key>NSHighResolutionCapable</key><true/>' \
		'</dict>' \
		'</plist>' > "$$app/Contents/Info.plist"; \
	codesign --force --deep --sign - "$$app" >/dev/null 2>&1 || true; \
	ln -s /Applications "$$stage/Applications"; \
	hdiutil create -quiet -volname "edgeway $$ver" -srcfolder "$$stage" -ov -format UDZO "$(MAC_DMG)"; \
	echo "==> Done: $(MAC_DMG) ($$(du -h "$(MAC_DMG)" | awk '{print $$1}')) v$$ver"

win:
	@echo "==> Building edgeway.exe (v$(VER_CLEAN))"
	@CGO_ENABLED=0 GOOS=windows GOARCH=$(WIN_ARCH) go build -trimpath \
		-ldflags="$(LDFLAGS) -H=windowsgui -X main.version=$(VER_CLEAN)" \
		-o edgeway.exe ./cmd

# Incremental Android APK pipeline:
#   1. Go/HTML sources  -> app/libs/edgeway.aar       (only runs gomobile bind when Go/HTML changes)
#   2. edgeway.aar      -> app/build/classes.jar + lib (only unzips when AAR changes)
#   3. Java + classes   -> app/build/stage/classes.dex (only runs javac + d8 when Java/AAR changes)
#   4. Manifest + stage -> app/edgeway.apk             (links version, packages, aligns, signs)
$(AAR): $(GO_APP_SRCS)
	@echo "==> Binding Go mobile library ($(AAR))"
	@mkdir -p $(dir $(AAR))
	@PATH="$(APK_PATH)" ANDROID_HOME="$(ANDROID_SDK)" ANDROID_SDK_ROOT="$(ANDROID_SDK)" \
		gomobile bind -target=$(ANDROID_TARGETS) -androidapi $(MIN_SDK) -trimpath \
		-ldflags="-s -w -checklinkname=0 -X github.com/boostguy/edgeway.Version=$(VER_CLEAN)" \
		-o $(AAR) ./mobile

$(APP_OUT)/classes.jar: $(AAR)
	@echo "==> Extracting AAR classes and native libraries"
	@rm -rf $(APP_OUT)/jni $(APP_OUT)/stage/lib
	@mkdir -p $(APP_OUT)/stage
	@unzip -q -o $(AAR) classes.jar 'jni/*' -d $(APP_OUT)
	@mv $(APP_OUT)/jni $(APP_OUT)/stage/lib
	@touch $@

$(APP_OUT)/stage/classes.dex: $(JAVA_SRCS) $(APP_OUT)/classes.jar
	@echo "==> Compiling Java & converting to DEX"
	@rm -rf $(APP_OUT)/classes $(APP_OUT)/app.jar $(APP_OUT)/stage/classes*.dex
	@mkdir -p $(APP_OUT)/classes $(APP_OUT)/stage
	@PATH="$(APK_PATH)" javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options \
		-classpath "$(ANDROID_JAR):$(APP_OUT)/classes.jar" \
		-d $(APP_OUT)/classes $(JAVA_SRCS)
	@PATH="$(APK_PATH)" jar cf $(APP_OUT)/app.jar -C $(APP_OUT)/classes .
	@"$(BT)/d8" --lib "$(ANDROID_JAR)" --min-api $(MIN_SDK) \
		--output $(APP_OUT)/stage $(APP_OUT)/classes.jar $(APP_OUT)/app.jar

$(APP_OUT)/res.zip: $(RES_SRCS)
	@echo "==> Compiling Android resources"
	@mkdir -p $(APP_OUT)
	@rm -f $@
	@"$(BT)/aapt2" compile --dir app/res -o $@

apk: $(APP_OUT)/stage/classes.dex $(APP_OUT)/res.zip app/AndroidManifest.xml
	@set -e; \
	ver="$(VER_CLEAN)"; \
	code="$(VERSION_CODE)"; \
	echo "==> Packaging & signing $(APK) (v$$ver, code $$code)"; \
	mkdir -p $(APP_OUT); \
	rm -f $(APP_OUT)/base.apk $(APP_OUT)/aligned.apk; \
	"$(BT)/aapt2" link \
		-o $(APP_OUT)/base.apk \
		-I "$(ANDROID_JAR)" \
		--manifest app/AndroidManifest.xml \
		--min-sdk-version $(MIN_SDK) \
		--target-sdk-version $(TARGET_SDK) \
		--version-code "$$code" \
		--version-name "$$ver" \
		$(APP_OUT)/res.zip; \
	(cd $(APP_OUT)/stage && zip -q -0 -X ../base.apk classes*.dex && zip -q -9 -r -X ../base.apk lib); \
	"$(BT)/zipalign" -f 4 $(APP_OUT)/base.apk $(APP_OUT)/aligned.apk; \
	ks="$(ANDROID_KEYSTORE)"; \
	if [ ! -f "$$ks" ]; then \
		mkdir -p "$$(dirname "$$ks")"; \
		PATH="$(APK_PATH)" keytool -genkeypair -keystore "$$ks" \
			-storepass "$(ANDROID_KEYSTORE_PASS)" \
			-alias "$(ANDROID_KEY_ALIAS)" -keypass "$(ANDROID_KEY_PASS)" \
			-dname "CN=Android Debug,O=Android,C=US" \
			-keyalg RSA -keysize 2048 -validity 10000; \
	fi; \
	rm -f $(APK).idsig; \
	PATH="$(APK_PATH)" "$(BT)/apksigner" sign --ks "$$ks" \
		--ks-key-alias "$(ANDROID_KEY_ALIAS)" \
		--ks-pass "pass:$(ANDROID_KEYSTORE_PASS)" \
		--key-pass "pass:$(ANDROID_KEY_PASS)" \
		--v4-signing-enabled false \
		--out $(APK) $(APP_OUT)/aligned.apk; \
	PATH="$(APK_PATH)" "$(BT)/apksigner" verify --print-certs $(APK) >/dev/null; \
	echo "==> Done: $(APK) ($$(du -h $(APK) | awk '{print $$1}')) v$$ver"

$(IOS_XCFRAMEWORK): $(GO_APP_SRCS)
	@echo "==> Binding Go iOS XCFramework ($(IOS_XCFRAMEWORK))"
	@mkdir -p $(dir $(IOS_XCFRAMEWORK)) /tmp/clang-module-cache
	@CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache \
		CGO_CFLAGS="-fmodules-cache-path=/tmp/clang-module-cache" \
		PATH="$(GOPATH_BIN):$(PATH)" \
		gomobile bind -target=$(IOS_TARGETS) -iosversion=$(IOS_MIN_VER) -trimpath \
		-ldflags="-s -w -checklinkname=0 -X github.com/boostguy/edgeway.Version=$(VER_CLEAN)" \
		-o $(IOS_XCFRAMEWORK) ./mobile

xcframework: $(IOS_XCFRAMEWORK)

ios-proj:
	@python3 ios/gen_xcodeproj.py

ios-sim: $(IOS_XCFRAMEWORK)
	@echo "==> Building iOS Simulator app (Edgeway.app + PacketTunnel.appex)"
	@xcodebuild -project $(IOS_PROJECT) -scheme Edgeway -configuration Debug \
		-sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
		-derivedDataPath $(IOS_BUILD)/sim \
		CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache \
		CODE_SIGNING_ALLOWED=NO \
		MARKETING_VERSION="$(VER_CLEAN)" CURRENT_PROJECT_VERSION="$(VERSION_CODE)" \
		build

ios: $(IOS_XCFRAMEWORK)
	@echo "==> Building iOS device app (Edgeway.app + PacketTunnel.appex, v$(VER_CLEAN))"
	@SIGN_FLAG="CODE_SIGNING_ALLOWED=NO"; \
	if grep -Eq '^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*[A-Z0-9]{10}' ios/Config.xcconfig; then \
		SIGN_FLAG="CODE_SIGNING_ALLOWED=YES"; \
	fi; \
	xcodebuild -project $(IOS_PROJECT) -scheme Edgeway -configuration Release \
		-sdk iphoneos -destination 'generic/platform=iOS' \
		-derivedDataPath $(IOS_BUILD)/device \
		CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache \
		$$SIGN_FLAG \
		MARKETING_VERSION="$(VER_CLEAN)" CURRENT_PROJECT_VERSION="$(VERSION_CODE)" \
		build

# Tag HEAD and push the tag to trigger a GitHub Release (override with TAG=v1.1.0).
release:
	@set -e; \
	if ! git diff --quiet || ! git diff --cached --quiet; then \
		echo "Error: working tree has uncommitted changes; commit them first." >&2; \
		exit 1; \
	fi; \
	git fetch --tags origin; \
	tag="$(TAG)"; \
	if [ -z "$$tag" ]; then \
		last=$$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' | sort -V | tail -1); \
		if [ -z "$$last" ]; then \
			tag="v1.0.1"; \
		else \
			tag=$$(printf '%s' "$$last" | awk -F'[v.]' '{ printf "v%d.%d.%d", $$2, $$3, $$4+1 }'); \
		fi; \
	fi; \
	case "$$tag" in v*) ;; *) tag="v$$tag" ;; esac; \
	echo "==> Tagging and pushing $$tag"; \
	git tag "$$tag"; \
	git push origin HEAD "$$tag"

all: macos win apk

test:
	go test -race ./...

clean:
	rm -rf edgeway edgeway.exe $(MAC_DMG) $(APP_OUT) app/libs $(APK) $(APK).idsig $(IOS_BUILD) ios/Frameworks
