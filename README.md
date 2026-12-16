<p align="center">
  <img src="docs/app-icon.png" width="96" height="96" alt="云渡应用图标">
</p>

# 云渡 · Yundu

macOS 原生按应用代理启动台。选好本机的代理客户端，从一个窗口启动 Codex、Claude、Gemini、Antigravity 和自己添加的 App，也可以在断开代理前逐个退出。云渡使用你已有的代理服务，账号和节点由对应客户端管理。

[下载安装包](https://github.com/zealerFT/yundu/releases/latest) · [版本记录](https://github.com/zealerFT/yundu/releases)

<p align="center">
  <img src="docs/images/launcher.png" width="600" alt="云渡主界面：选择代理、查看应用运行状态，以及启动和退出应用">
</p>

## 安装

1. 从 Release 的 **Assets** 下载 `Yundu-版本号-macOS-universal.zip`，支持 Apple 芯片与 Intel Mac。主程序的最低部署目标为 macOS 13。可选网络扩展的兼容范围取决于 ProxyBridge。
2. 下载同版本的 `SHA256SUMS.txt`，在两个文件所在的目录运行 `shasum -a 256 -c SHA256SUMS.txt`，应显示 `OK`。
3. 解压，将 **云渡.app** 拖入个人「应用程序」文件夹。发行包使用本地代码签名，尚未经过 Apple 公证。请在确认下载来源后，按 macOS 的安全提示操作，也可从下方的源码构建。

## 第一次使用

1. 在代理客户端连接节点。首次使用点 **添加 VPN**，选择客户端的 `.app`。添加多个客户端后，可在 **VPN → 管理 VPN** 中设置默认项。
2. 客户端需提供回环地址上的免认证 HTTP、混合或 SOCKS5 端口。将端口留空可尝试从系统代理设置识别。仅提供系统隧道的 VPN 需要另行开启本机代理端口。
3. 点应用行的 **启动**。对已经在云渡外运行的 App，可点 **接入代理**，保存工作后确认重新打开。
4. 改用另一条线路或断开 VPN 前，可逐个点 **退出**，待进程退出后再点 **结束会话**。关闭云渡窗口时，菜单栏仍可管理会话。

**启动前核对线路（1.3.7 起）**　先点 **验证连接** 可查看代理出口地区，不会打开目标应用。启动时云渡通过所选代理请求 `https://www.cloudflare.com/cdn-cgi/trace`，只从响应中提取地区代码，不保存 IP 或原始响应。中国香港（HK）和中国澳门（MO）出口需要逐次确认，默认取消；无法识别时只能重试或取消。请在代理客户端核对所选节点。确认后地区变化会终止本次启动。

出口检测只反映这次请求，不保证目标服务、分流规则或应用自行重启后的连接使用相同出口。正在运行的应用不会因取消本次启动而自动退出。

## 两种代理方式

| 方式 | 适合场景 | 界面状态的含义 |
| --- | --- | --- |
| 按应用启动 | App 支持代理环境变量或 Chromium 启动参数 | 「代理端口可用」表示经所选代理的 HTTPS 预检通过。自行建立连接的组件仍可能直连。 |
| 清单共享接管 | 原生 App 或包内辅助进程忽略启动参数 | 点 Claude 或 Gemini 会先列出接管清单。确认后由 ProxyBridge 转发命中规则的新连接。也可从「连接详情」主动启用。 |

默认方式可独立使用。首次使用共享接管时，按「连接详情」提示安装随包提供的 ProxyBridge 组件，并在 macOS 系统设置中授权网络扩展。系统服务和包外工具可能有独立的进程身份。应用行的「运行中」表示已识别主进程，线路验证结果另行显示。

## PAC 与浏览器登录

浏览器打开授权页时沿用自己的线路。在 **PAC 配置** 中选应用，可查看登录域名、可选登录方式和原生服务域名，复制规则到代理客户端后点 **重新检查**。使用浏览器独立代理时，还需核对该浏览器的设置。请让 `localhost`、`127.0.0.1` 和 `::1` 保持直连，以便浏览器把授权结果交回本机 App。

<p align="center">
  <img src="docs/images/pac.png" width="600" alt="云渡 PAC 配置：查看 Codex 登录域名的首选线路并复制登录规则">
</p>

## 排查与反馈

- **启动失败**　打开「启动日志」，复制本次尝试。首次使用建议先看第一个失败阶段，如端口归属、PAC、扩展授权或 HTTPS 验证。
- **网页已登录，App 还在等待**　从应用行的「…」检查 PAC 和登录回跳。远端授权域名与本机回跳地址需要分别处理。
- **关了窗口，应用仍在运行**　使用应用行的「退出」，并处理 App 自己的保存提示。强制退出可能丢失未保存的工作。
- 反馈时提供云渡版本、macOS 版本和必要的脱敏日志。发布截图前检查邮箱、节点名及 IP，省略完整授权回跳 URL、授权码、Cookie、订阅链接和令牌。[提交 Issue](https://github.com/zealerFT/yundu/issues)

## 从源码构建

在 macOS 上安装 Xcode Command Line Tools 和 Go 1.22 或更高版本，然后运行：

```sh
git clone https://github.com/zealerFT/yundu.git
cd yundu
(cd Wire && go test ./...)
./build.sh --universal
```

构建脚本下载固定版本的 ProxyBridge，校验 SHA-256 和安装包签名，并把通用安装包与校验文件写入 `dist/`。直接运行 `./build.sh` 可生成当前 CPU 架构的本机构建。应用代码位于 `Sources/`，回环中继和探针位于 `Wire/`。

## 第三方组件

随安装包分发的 ProxyBridge 4.1.3 来自 InterceptSuite，其 MIT 许可声明包含在源码和应用资源中。[上游版本](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.1.3_Macos) · [组件许可证](Packaging/ProxyBridge-LICENSE.txt)
