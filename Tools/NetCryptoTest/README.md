# NET-04 MU 0.97d 网络加密 PC 验证（隔离测试工程）

本目录是 NET-04 独立算法验证工作区，不包含游戏运行时代码，不改动原仓库
客户端 / 服务端 / 数据库 / main 分支。所有密钥均为纯合成夹具，不来自
Enc1.dat / Dec1.dat / Enc2.dat / Dec2.dat。

## 目录结构

```
NetCryptoTest/
  Cpp/SimpleModulusOracle/   C++ 参考 oracle（移植自仓库 SimpleModulus.cpp/.h）
    SimpleModulusOracle.h/.cpp   算法主体（仅类型/加载方式适配，算法体逐行对照）
    main.cpp                     向量驱动：加解密、比对、损坏块拒绝
    synthetic_keys.h             生成的合成密钥（勿手改）
  CSharp/SimpleModulusPort/  C# 对照工程（.NET SDK 8.x 编译运行）
    SimpleModulusPort.csproj
    Program.cs
  TestVectors/
    vectors.txt                  简单文本夹具（向量名/明文HEX/有效长度）
    algorithm-vectors.json       便携夹具（含合成密钥 + 向量）
  Reference/
    gen_fixture.py               生成合成密钥与向量夹具
    reference_openmu.py          独立参考模型（字节管线，参照 OpenMU 公开实现）
    compare_cipher.py            C++ vs 参考模型 11 字节密文逐字节比对
    cross_language_check.py      三方密文比对 + C++↔C# 双向解密交换
    stream_check.py              多块分片帧比对（C++/C#/参考模型，含尾块）
    framing_check.py             C3/C4 封包框架比对（参考模型：头/串行号/分支/大小字段）
    keyload_check.py             LoadKey 密钥文件 chunk 解析框架比对（参考模型）
    spe_xor_check.py            SPE 链式 XOR 组装/反解框架比对（参考模型）
  Results/
    environment.txt              环境盘点（实际采集）
    cpp-test.log                C++ oracle 运行日志（13/13）
    python-parity.log           参考模型运行日志
    parity-compare.log          C++ vs 参考模型比对日志
    csharp-test.log             C# 端口运行日志（13/13）
    csharp-parity-compare.log   C# / C++ / Python 三方密文比对
    cross-language-decrypt.log  C++↔C# 双向解密交换日志（12/12）
    stream-check.log            多块分片帧比对日志（3/3 MATCH）
    framing-check.log           C3/C4 封包框架比对日志（6/6 PASS）
    keyload-check.log           LoadKey chunk 解析框架比对日志（6/6 PASS）
    spe-xor-check.log           SPE 链式 XOR 组装/反解比对日志（7/7 PASS）
    server-lib-audit.txt        服务端 SimpleModulus.lib 静态符号/格式/反汇编审计
    audit-notes.txt             服务端主体/明文 XorData 层补充核对记录
    parity-report.txt           比对报告（已验证 / 未验证）
    send-path-risk.txt          发送路径未初始化缓冲风险分析
    c3-offline-check.txt        C3/C4 外层封包离线核对
  scripts/run_linux.sh          本机一键流水线（夹具 → C++ → Python → C# → 跨语言比对）
```

## 本机复现（Linux 沙箱已验证）

```bash
# 可选：安装 .NET SDK 8.x 后，脚本自动编译运行 C# 并做跨语言比对；
# 检测不到 dotnet 时自动跳过 C# / 跨语言阶段。
bash scripts/run_linux.sh
```

流水线：生成夹具 → g++ 编译 oracle → 运行 oracle → 运行参考模型并逐字节比对
→ 编译运行 C# 端口 → 三方密文比对 + C++↔C# 双向解密交换 → 多块分片帧比对
→ C3/C4 封包框架比对 → LoadKey chunk 解析框架比对 → SPE 链式 XOR 组装/反解比对。
当前结果：C++ 13/13、C# 13/13；三方密文 12/12 MATCH；C++↔C# 双向解密 12/12；
多块分片帧 3/3 MATCH；封包框架 6/6 PASS；密钥文件解析框架 6/6 PASS；
SPE 链式 XOR 7/7 PASS。

## 已完成项

- C++ oracle 编译运行、损坏块拒绝；C# 端口在 .NET SDK 8.0.428 下编译运行。
- 跨语言双向解密：C++ 密文送 C#、C# 密文送 C++，均还原明文与有效长度。
- 未验证项仅为真实发送路径与联机协议兼容性（见 parity-report.txt）。

## 边界声明

- 算法层离线通过 ≠ 真实 C3/C4 联机协议兼容。
- SendPacket 局部缓冲未清零，尾块未初始化字节的风险见 Results/send-path-risk.txt。
- 本工程不启动游戏服务端、不连接公网、不发送游戏数据。
