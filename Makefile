.DEFAULT_GOAL := help
.PHONY: help lint test build package clean

help: ## 列出可用命令
	@awk -F ':.*## ' '/^[a-z]+:.*## / { printf "make %-9s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

lint: ## 检查 Swift 格式，不改文件
	swiftformat . --lint

test: ## 运行核心包单元测试
	swift test --package-path Packages/KeySentryKit

build: ## 只验证 App 能否编译（Debug）
	xcodegen generate
	@trap 'bash Scripts/unregister-built-apps.sh' EXIT; \
	xcodebuild -project KeySentry.xcodeproj -scheme KeySentry -configuration Debug -derivedDataPath .build/DerivedData build

package: ## 构建双架构 Release，发布包放进 dist/（不含测试）
	bash Scripts/build.sh --skip-tests

clean: ## 删除构建产物（.build/、dist/）
	bash Scripts/unregister-built-apps.sh
	rm -rf .build Packages/KeySentryKit/.build dist
