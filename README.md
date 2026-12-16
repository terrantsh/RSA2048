# RSA C demo

This example uses publicly known private keys and insecure demo randomness.
Do not use it for production. RSA-1024 is for legacy testing only.

## 编译期选择密钥长度

默认 2048 位。在 rsa_config.h 中修改默认的 ENABLE_RSA2048 定义，或用以下命令任选一行。
每次切换都要重新编译全部源文件，所有编译单元必须使用相同配置。

```sh
cc -O2 -DENABLE_RSA1024=1 main.c rsa.c bignum.c -o rsa1024
cc -O2 -DENABLE_RSA2048=1 main.c rsa.c bignum.c -o rsa2048
cc -O2 -DENABLE_RSA4096=1 main.c rsa.c bignum.c -o rsa4096
```

| 宏 | 密文长度（字节） | PKCS#1 v1.5 单块明文上限（字节） |
| --- | ---: | ---: |
| ENABLE_RSA1024 | 128 | 117 |
| ENABLE_RSA2048 | 256 | 245 |
| ENABLE_RSA4096 | 512 | 501 |

宏值只能为 0 或 1，且只能启用一个。keys.h 自动选择相应测试密钥。
替换密钥时，模数、指数及 CRT 参数必须来自同一密钥对。4096 位需要更多栈空间。

运行对应程序会检查两条加解密路径，成功返回 0。二进制输入要传入实际字节数。
示例中的 sizeof 仅适用于长度恰好等于数据长度的数组。

**仅供学习测试。** 所有示例私钥均公开，原有随机数生成方式不安全。1024 位仅用于旧系统兼容测试。
