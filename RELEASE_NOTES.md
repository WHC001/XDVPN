# XDVPN v1.6.0

## 更新了什么

- **新增深信服 EasyConnect 支持**。协议选 `easyconnect`，填服务器地址、端口（深信服常用 443 或 44300）、用户名、密码即可连接。该模式只提供本地 SOCKS5 出口（纯代理模式），不创建 utun、不改系统路由/DNS，也不需要免密 sudo。
  - 需要额外安装 zju-connect（见下文「EasyConnect 安装」），二进制不随 App 分发。
  - 与官方 EasyConnect 客户端**互斥**：服务端同账号只保留一个会话，连接前请先退出官方客户端；检测到官方客户端在运行时会拒绝连接。
  - 该引擎不校验服务端证书（zju-connect 内置跳过 TLS 校验）。
  - 支持用户名/密码 + 短信/一次性验证码；TOTP 密钥、图形验证码、CAS 登录暂不支持。
- **新增多账户管理**：新建、复制、重命名、删除账户，一键切换；表单改动自动保存到对应账户，密码仍按账户存入 Keychain。
- **新增服务器证书指纹固定**：勾选「信任服务器证书」后，首次连接自动记录指纹，之后只接受同一张证书；服务器更换证书时可一键清除旧指纹重新学习。
- **新增二次验证码（OTP）支持**：勾选后每次连接前弹窗输入，验证码不保存；自动连接（启动 / Wi-Fi 按需 / 掉线重连）会跳过需要验证码的账户，避免无人值守时卡住。
- **新增自定义 DNS 服务器**：可填 IPv4 地址覆盖服务器下发的 DNS，留空则沿用原有行为。
- 修复纯代理模式下，服务器要求选择认证组时，密码可能被当成组名并出现在错误提示里的问题。

## 升级说明

本版更新了系统组件（helper）。首次启动后如果菜单栏提示需要配置，请点一次「一键配置」完成升级。

仅使用 EasyConnect 的用户不需要配置系统组件，整个流程在用户态运行。

## EasyConnect 安装

从 [zju-connect Releases](https://github.com/Mythologyli/zju-connect/releases) 下载对应架构（Apple Silicon 选 `darwin-arm64`，Intel 选 `darwin-amd64`），解压后：

```bash
cp zju-connect /opt/homebrew/bin/zju-connect    # Intel Mac 用 /usr/local/bin/
chmod +x /opt/homebrew/bin/zju-connect
xattr -d com.apple.quarantine /opt/homebrew/bin/zju-connect
/opt/homebrew/bin/zju-connect -version          # 验证能运行
```

连接成功后，把 Surge、curl 等客户端指向 `SOCKS5 127.0.0.1:5180`（端口可在界面修改）。

## 安装

1. 下载下面的 `XDVPN-v1.6.0.zip` 并解压。
2. 把 `XDVPN.app` 拖进 `/Applications/`。
3. 双击 `/Applications/XDVPN.app`；如果被 Gatekeeper 拦截，在“系统设置 → 隐私与安全性”中选择“仍要打开”。
4. 菜单栏出现锁盾图标后，首次使用请点“一键配置”安装系统组件（仅 EasyConnect 用户可跳过）。

## OpenConnect

OpenConnect 9.21 已随 XDVPN.app 内置，用户机器不需要预装 Homebrew 或 OpenConnect。

## 说明

- 未经 Apple 公证：个人自用项目，没有 Apple Developer 账号。源码公开，可自行运行 `./build.sh` 从头构建。
- 支持 macOS 14+。
