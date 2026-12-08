# 自动整数方法 VM v1 契约

2026-11-11 已实现研发预览；2026-11-13完成Android13/4KB设备独立样例联调及RELRO加载修复，完整设备矩阵仍待验。适用于自有包内、签名仅含 JVM int 类别（boolean/byte/char/short/int）的静态或不使用 this 的实例方法，返回同类别。排除构造器、同步/native/abstract 方法、异常处理表、对象/字段/数组/调用/浮点/long 指令。必须逐方法报告支持与跳过原因，显式选择不支持的方法时构建失败。

调用：`com.appshield.runtime.ShieldVm.execute(String programHex, int[] initialLocals): int`，运行库类静态加载 `appshield_vm`，原方法体替换成参数入槽与 JNI 调用。实例方法 local 0 为未使用的 this 槽（填0）；其余输入按原局部变量槽放置。运行库 AAR 携带四 ABI SO，目标工程不需要新增 NDK 构建。

程序按32位小端字编码成十六进制。前五字为 magic `0x41535631`、maxStack、maxLocals、instructionCount、seed。后续每条指令为三个字 opcode/a/b；这些字依次与 stream(seed,wordIndex) 异或。stream以uint32计算：x=seed+0x9e3779b9*(index+1)，x=(x^(x>>>16))*0x7feb352d，x=(x^(x>>>15))*0x846ca68b，返回x^(x>>>16)。seed由构建材料与方法身份派生，不视为秘密。最多4096条指令，stack/locals各最多256，执行预算10000000步；超预算抛出明确异常。

| opcode | 语义 | a/b |
| --- | --- | --- |
| 1/2/3/4 | CONST/LOAD/STORE/IINC | 常量 / 槽 / 槽 / 槽与有符号增量 |
| 5/6 | POP/DUP | 0/0 |
| 10–21 | ADD/SUB/MUL/DIV/REM/NEG/SHL/SHR/USHR/AND/OR/XOR | 0/0 |
| 22–24 | I2B/I2C/I2S | 0/0 |
| 30 | GOTO | 绝对指令序号/0 |
| 31–36 | IFEQ/IFNE/IFLT/IFGE/IFGT/IFLE | 绝对指令序号/0 |
| 37–42 | IF_ICMPEQ/NE/LT/GE/GT/LE | 绝对指令序号/0 |
| 50 | IRETURN | 0/0 |

二元操作先弹右再弹左；条件比较遵循Java有符号int；溢出按32位截断，移位量&31，DIV/REM零除抛ArithmeticException，MIN_VALUE/-1保持Java结果（MIN_VALUE/0）。其他非法程序/输入、栈槽或预算错误抛IllegalStateException。Native必须避免C++有符号溢出、负数左移和MIN/-1未定义行为。

该方案将原JVM算法从DEX移至自定义指令解释执行，编码可逆且执行器仍能分析，不宣称不可逆。证据需包括真实JNI行为对照、异常与边界、APK方法体检查、ABI/API与设备运行；核心算法样例不能用仅SDK转发的ML Kit流程替代。

## 使用与覆盖

客户端勾选“整数核心方法保护（VM 首版）”，在选择器中填写自有类、类名前缀加 `*`，或精确方法，例如 `com.example.core.Rules#calculate(II)I`。默认 `*` 只选择保护包范围内符合条件的方法；建议先选少量非高频核心方法做兼容测试。对象操作、SDK 转发和完整界面流程不在首版范围。

任务快照示例：

```json
"methodVm": {
  "enabled": true,
  "selectors": ["com.example.core.Rules#calculate(II)I"]
}
```

该对象位于 `protection` 中，省略时关闭。客户端按逗号或换行拆分选择器。构建索引和交付报告的 `methodVm` 含 `enabled`、`protectedCount`、`eligibleCount`、`skippedCount` 和逐方法 `methods`。状态为 `VM_PROTECTED`、`VM_ELIGIBLE`（未开启）、`VM_NOT_SELECTED` 或 `VM_SKIPPED`，并附原因；已保护项附协议版本与程序摘要（`programSha256`为ASCII十六进制文本的SHA-256）。精确方法未找到/未保护、开启后零覆盖均失败，类/前缀选择下不支持的方法记录跳过原因。

运行时每次调用分配参数数组、解码程序并解释执行；不承诺无性能损耗。执行超过一千万条 VM 指令会抛 `IllegalStateException/VM_INSTRUCTION_LIMIT`，这与无限制的原方法不同，需根据真实输入验证。限制保护方法数量和调用频率，完成配对性能测试后再扩大范围。

## 2026-11-11 验证记录

- `APPSHIELD_ANDROID_TESTS=true APPSHIELD_RUN_E2E=true ./gradlew verify :shield-runtime:lintRelease` 通过：77项中76通过、1项外部业务工程测试因未指定工程而跳过。Java/Kotlin方法在真实宿主JNI上做输入与异常对照；另有30314项Native协议独立检查和ASan/UBSan检查。
- VM开启的实际AAR/插件构建与签名覆盖Gradle7.5/AGP7.4.2/API19、7.6.3/AGP7.3.1/API20、8.2.1/AGP8.2.1/API21、8.14.2/AGP8.11.1/API21。插件普通构建另覆盖Gradle7.4和8.13。构建通过不等于对应Android版本运行通过。
- 同源码、同测试证书的APK配对：基线在JADX中可见循环、位移和分支；VM包同一调用点替换为 `ShieldVm.execute`，算法转为35条自定义指令。样例精确选择1方法并保护1方法，15个其他方法记录不支持原因。
- 四ABI库检查JNI导出和16KB ELF段对齐通过；有既存Native库时按原ABI集合裁剪VM库，无既存Native库时保留四ABI。此项不是16KB设备验收。
- 当前ADB无设备，本轮没有Android设备上的VM运行、低API设备、耗时或Hook防护验收。静态结果仅证明原算法不再直接显示为Java方法体，不证明自定义指令无法恢复；Prompt Injection仍为独立实验项。

制品与独立证据位于 `out/integer-vm-v1/`。

## 2026-11-13 真机联调与修复

- 旧包在Android13/4KB小米设备加载SO时因RELRO保护跨越未映射页崩溃。链接脚本补齐真实`.data.rel.ro`加载范围，保持NDK25/API19与16KB对齐，保留RELRO。新增`ElfImage.verify_relro`检查4KB/16KB映射及相邻可写数据；`python3 native/tests/test_relro.py`含3项回归。仅检查LOAD的p_align不足以保证可加载。
- 修复包与同源码/同证书基线在设备显示相同字符串、反射、intern及算法指纹。64位/32位ART各30314项协议检查、各10081组最终APK程序行为对照通过；两种篡改样例启动被拒绝。
- 30组配对进程冷启动：基线p50/p95 208/241ms，VM 208/231ms，样例达到预算；不是业务性能验收。短方法微基准arm64 Java/VM中位约0.0215/4.5713μs、32位0.0265/5.8629μs，相对解释开销明显，不能据冷启动结果扩大高频方法覆盖。
- 修复制品、原始数据及安装包核对位于`out/device-validation-20261113/`；旧11月11日DMG为历史故障版本。API19/20、16KB设备、32位整包安装、多进程、业务与Hook验收继续保留待完成。
