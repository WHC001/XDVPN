# XDVPN

极简 macOS 菜单栏 VPN 客户端，openconnect 的 GUI 包装。

不信任闭源 VPN 客户端，又烦每次手敲 `sudo openconnect ...` 和输密码，而且 openconnect 命令行不能保存密码，所以自己做了一个。

## 相比原版新增

本仓库在原版基础上新增以下功能（v1.6.0）：

| 新增功能 | 说明 |
|---|---|
| **深信服 EasyConnect 支持** | 原版只支持 openconnect 标准协议；本版通过外部安装的 zju-connect 接入 EasyConnect 私有协议，提供本地 SOCKS5 出口，无需 sudo |
| **多账户管理** | 新建 / 复制 / 重命名 / 删除 / 切换多个 VPN 账户，表单改动自动保存，密码按账户独立存 Keychain |
| **认证组（authgroup）** | 登录时需要选组的服务器（组 + 用户名 + 密码）可以连接，填错时会列出可选组 |
| **服务器证书指纹固定** | 首次连接自动记录指纹，之后只接受同一张证书；换证书可一键清除重新学习 |
| **二次验证码（OTP）** | 连接前弹窗输入，不落盘；自动连接会跳过此类账户 |
| **自定义 DNS 服务器** | 可指定 IPv4 DNS 覆盖服务器下发值 |

## 特性

- 菜单栏常驻，无 Dock 图标
- 一次授权，之后连接/断开零弹窗
- 密码存 Keychain，7 天无活动弹 Touch ID
- 崩溃不坏路由（def1 技巧，不碰系统默认路由）
- 启动自愈 + 退出自清 + 休眠唤醒自动重连
- 支持 anyconnect / nc / gp / pulse / f5 / fortinet / array
- 支持深信服 EasyConnect（通过外部安装的 zju-connect，纯代理模式）

## 安装

下载 [Release](https://github.com/kafeifei/XDVPN/releases/latest) 里的 `XDVPN-v*.zip`，解压后把 `XDVPN.app` 拖进 `/Applications/`。

Release 包已内置 OpenConnect；用户机器不需要预装 Homebrew 或 openconnect。

### 首次打开

XDVPN 目前未做 Apple 公证，首次打开可能会被 macOS Gatekeeper 拦截。推荐流程：

1. 双击 `/Applications/XDVPN.app`，看到系统拦截提示后点“完成”或关闭弹窗。
2. 打开“系统设置 → 隐私与安全性”。
3. 在页面底部找到 XDVPN 的拦截提示，点击“仍要打开”。
4. 再次确认打开。

如果系统设置里没有出现“仍要打开”，也可以在终端执行：

```bash
xattr -dr com.apple.quarantine /Applications/XDVPN.app
open /Applications/XDVPN.app
```

## 使用

1. 菜单栏出现锁盾图标，点开弹窗
2. 底部点"一键配置"安装系统组件（仅首次）
3. 填服务器、用户名、密码，点连接（服务器登录要选组时，再填「认证组」）

## EasyConnect（深信服）

EasyConnect 是深信服的私有协议，openconnect 不支持。XDVPN 通过调用外部安装的
[zju-connect](https://github.com/Mythologyli/zju-connect) 实现，二进制**不随 App 分发**。

### 安装 zju-connect

从 [Releases](https://github.com/Mythologyli/zju-connect/releases) 下载对应架构
（Apple Silicon 选 `darwin-arm64`，Intel 选 `darwin-amd64`），解压后：

```bash
# Apple Silicon
cp zju-connect /opt/homebrew/bin/zju-connect
# Intel Mac 则放到 /usr/local/bin/zju-connect

chmod +x /opt/homebrew/bin/zju-connect
xattr -d com.apple.quarantine /opt/homebrew/bin/zju-connect   # 解除下载隔离
/opt/homebrew/bin/zju-connect -version                        # 验证能跑
```

也可以用环境变量 `XDVPN_EASYCONNECT_BIN` 指定任意路径。

### 连接

1. 协议选 `easyconnect`，运行模式自动锁定为「纯代理模式」
2. 填服务器地址（不带端口）、**端口**（深信服常用 443 或 44300）、用户名、密码
3. 服务端要求短信/一次性验证码时，勾选「需要二次验证码」，连接前弹窗输入
4. 连接成功后，把客户端（Surge、curl 等）指向 `SOCKS5 127.0.0.1:5180`（端口可在界面改）

### 与标准协议的差异

| 项 | 行为 |
|---|---|
| 运行模式 | 只有纯代理模式，不创建 utun、不改系统路由/DNS |
| 分流 | 由服务端下发的 IP 段和域名资源决定，不接入本 App 的分流设置 |
| 证书 | zju-connect 固定跳过 TLS 校验（`InsecureSkipVerify`），无法固定指纹 |
| 认证方式 | 支持用户名/密码 + 短信/一次性验证码；TOTP 密钥、图形验证码、CAS 不支持 |
| 免密 sudo | 不需要，整个流程用户态运行 |
| 官方客户端 | **互斥**：服务端同账号只保留一个会话，连接前会检测并拒绝，需先退出官方 EasyConnect |

密码通过 `ZJU_CONNECT_PASSWORD` 环境变量传给子进程，不出现在命令行参数里。

## 路由安全

用 def1 技巧替代 vpnc-script：加两条 `/1` 路由覆盖 default，**不替换**系统原有默认路由。

```
route add -net 0.0.0.0/1   -interface utun4
route add -net 128.0.0.0/1 -interface utun4
```

openconnect 崩溃 → kernel 关 fd → utun 销毁 → `/1` 路由自动消失 → 网络立刻恢复。残留的 DNS 和 host route 由下次启动时的 cleanup 按 session 记录逐项删除。

## 安全

**sudoers**（2 条，仅白名单固定路径）：

```
<user> ALL=(root) NOPASSWD: /Library/PrivilegedHelperTools/com.kafeifei.xdvpn/xdvpn-openconnect
<user> ALL=(root) NOPASSWD: /Library/PrivilegedHelperTools/com.kafeifei.xdvpn/xdvpn-cleanup
```

**Helper 脚本**（位于 `/Library/PrivilegedHelperTools/com.kafeifei.xdvpn/`，目录和文件均为 root:wheel、用户不可写）：

| 文件 | 作用 |
|------|------|
| `openconnect/` | 从 App 内置资源安装来的 OpenConnect + 依赖 dylib |
| `xdvpn-openconnect` | 受控 OpenConnect wrapper，固定参数与 route script，只接受协议/用户/服务器 |
| `xdvpn-route-script` | openconnect `--script` 调用，做 def1 路由 + DNS + 写 session |
| `xdvpn-cleanup` | 停 openconnect + 按 session 记录逐项清理，幂等 |
| `xdvpn-dns-proxy` | 域名分流时代理指定后缀 DNS，并只清理带 XDVPN 标记的 resolver 文件 |

**凭据**：密码存 Keychain（`kSecAttrAccessibleWhenUnlocked`），其他字段 UserDefaults。

## 第三方依赖

Release 包内置了以下第三方软件，完整许可证文本见 [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES)：

| 组件 | 许可证 | 用途 |
|------|--------|------|
| [OpenConnect](https://www.infradead.org/openconnect/) | LGPL-2.1 | VPN 客户端核心 |
| [ocproxy](https://github.com/cernekee/ocproxy) | BSD-3-Clause | 用户态 SOCKS5 代理（纯代理模式） |
| [libevent](https://libevent.org/) | BSD-3-Clause | ocproxy 运行时依赖 |

OpenConnect 以 LGPL-2.1 授权，以动态链接方式使用；源码可从上游仓库获取。

### 不内置的可选组件

| 组件 | 许可证 | 用途 |
|------|--------|------|
| [zju-connect](https://github.com/Mythologyli/zju-connect) | AGPL-3.0 | EasyConnect 协议实现（用户自行安装，不在 Release 包内） |

zju-connect 采用 AGPL-3.0。XDVPN 只在运行时调用用户机器上已安装的二进制，
不复制、不修改、不分发它，因此 Release 包不涉及 AGPL 义务。如果你自行修改并
分发 zju-connect，需遵守其 AGPL-3.0 条款。

## 构建 & 发布

本地构建 release 包需要用 Homebrew 提供 OpenConnect 和 ocproxy 作为打包输入；版本范围由 `Vendor/openconnect.lock` 锁定为同一 major/minor、允许 patch 更新。

```bash
brew install openconnect ocproxy   # 仅构建者需要，用户安装 Release 不需要
./build.sh                         # 构建 .app
./build.sh release                 # 构建 + 打包 zip
```

改 `Resources/Info.plist` 版本号，并同步更新 `RELEASE_NOTES.md` 的版本标题和“更新了什么”。
打 tag 推送后，GitHub Actions 会校验两处版本一致，再自动构建并发布 Release。

## 卸载

菜单 → ⋯ → "卸载免密 sudo 配置"，然后 `rm -rf /Applications/XDVPN.app`。

## License

XDVPN 自身代码以 [MIT](LICENSE) 许可证发布。

Release 包内置的第三方组件各有其许可证（LGPL-2.1、BSD-3-Clause），详见 [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES)。
