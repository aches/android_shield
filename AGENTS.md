# 开发要求

禁止无意义封装：不要把没有复用价值、没有隐藏复杂性、没有表达稳定领域语义的一两行代码抽成方法。尤其是只做空值兜底、字段转发、简单 getter 包装。只有当该逻辑会复用、命名能显著解释业务意图、或能隔离复杂/易错约束时才封装；否则保持内联。

- 优先保证加固效果与兼容性。
- 产品为 Windows/macOS 本地桌面客户端；研发依据 DEV_DOCUMENT.md、AppShield_API.md、AppShield_STYLE.md。
- 实际实现与验收状态更新到 IMPLEMENTATION_STATUS.md，设备、性能、逆向验证按真实证据记录。
- 本地验证：`./gradlew verify`；Android TestKit 使用 `APPSHIELD_ANDROID_TESTS=true`；桌面真实构建签名测试使用 `APPSHIELD_RUN_E2E=true`。
- Native验证：`python3 native/tests/verify_native.py --ndk <NDK目录>`，Windows交叉验证加 `--android-only`。
