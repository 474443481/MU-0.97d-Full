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
  CSharp/SimpleModulusPort/  C# 对照工程（本机缺 dotnet，未编译）
    SimpleModulusPort.csproj
    Program.cs
  TestVectors/
    vectors.txt                  简单文本夹具（向量名/明文HEX/有效长度）
    algorithm-vectors.json       便携夹具（含合成密钥 + 向量）
  Reference/
    gen_fixture.py               生成合成密钥与向量夹具
    reference_openmu.py          独立参考模型（字节管线，参照 OpenMU 公开实现）
    compare_cipher.py            C++ vs 参考模型 11 字节密文逐字节比对
  Results/
    environment.txt              环境盘点（实际采集）
    cpp-test.log                 C++ oracle 运行日志
    python-parity.log            参考模型运行日志
    parity-compare.log           逐字节比对日志
    parity-report.txt            比对报告（已验证 / 未验证）
    send-path-risk.txt           发送路径未初始化缓冲风险分析
    c3-offline-check.txt         C3/C4 外层封包离线核对
  scripts/run_linux.sh          本机一键流水线
```

## 本机复现（Linux 已验证）

```bash
bash scripts/run_linux.sh
```

流水线：生成夹具 → g++ 编译 oracle → 运行 oracle → 运行参考模型 → 逐字节比对。
当前结果：12 个向量 C++ 与参考模型密文全部 MATCH，损坏块被校验拒绝。

## Windows PC 上待执行（NOT RUN）

1. 复核 Windows 版本、cl.exe、dotnet SDK、PowerShell，回填 Results/environment.txt。
2. 编译运行 C#：`cd CSharp/SimpleModulusPort && dotnet run -- ../../TestVectors/vectors.txt`，
   输出保存为 Results/csharp-test.log。
3. 追加跨语言双向解密：C# 密文对照 cpp-test.log；C#→C++、C++→C# 各跑一轮。

## 边界声明

- 算法层离线通过 ≠ 真实 C3/C4 联机协议兼容。
- SendPacket 局部缓冲未清零，尾块未初始化字节的风险见 Results/send-path-risk.txt。
- 本工程不启动游戏服务端、不连接公网、不发送游戏数据。
