# GitHub 开源 IPA 软件源

**只收录上游开发者公开发布的正版、开源、原始 IPA 文件；不重打包、不提供游戏 ROM、不提供破解/解锁软件及证书。**

## 在全能签中添加

复制以下地址（不要打开或复制 GitHub 网页地址）：

```
https://raw.githubusercontent.com/qjw951215-collab/GitHub-IPA-Source/main/source.json
```

打开全能签 → **资源** → **软件源** → **添加第三方软件源** → 粘贴链接 → 切换至 **应用库** 下拉刷新。应用条目包含图标、版本、大小、更新日期及官方 IPA 下载地址。点击下载，完成后进入 **资源 → App**，选择你自己的有效签名证书及匹配描述文件，通过应用内签名安装。软件源不提供或收集任何证书、密码、Apple ID、UDID 和兑换码。

Feather / 支持传统 AltStore JSON 格式的工具也可尝试添加同一地址。我们同时提供 `bundleIdentifier`、`developerName`、`localizedDescription` 和 `versions` 字段。**新版 AltStore Classic 可能要求开发者提供真实权限清单，因此不能保证所有应用都能从 AltStore 安装；优先推荐全能签和 Feather 的下载导入功能。** 源不执行远程安装、不绕过签名和平台限制，不保证新版 iOS 支持所有第三方应用。

## 软件分类

全能签原生分类采用整数：1 应用、2 游戏／模拟器、3 影音、4 工具。每条应用简介首行明确中文子类（阅读、效率、开发与服务器、实用工具等），兼顾签名器筛选和快速浏览。所有正常软件源条目仍可点击下载安装；模拟器不附游戏 ROM，正版内容请自行获取。

**越狱相关官方项目资料**另列在 [越狱相关资料目录](jailbreak-info.md) / [JSON](jailbreak-info.json)。它是信息目录，不是全能签 IPA 源；引用项目主页、官方支持范围和风险警示，不提供越狱利用包、注入包、绕过保护或签名证书，也不声称兼容当前 iOS。每日同步项目公开元数据。

## 自动更新与发现

- GitHub Actions 每 6 小时自动同步（北京时间 02:12 / 08:12 / 14:12 / 20:12）（也可在 Actions 手动运行）；GitHub 可能推迟计划任务。
- 已收录应用同步 GitHub 官方 Releases 的稳定版，并更新 Star、下载次数、图标及版本数据。按 Star 数量从高到低排序；相同 Star 时看下载量。
- 主发布路径始终是同一个 `source.json`；签名工具打开或下拉刷新时拉取新数据。签名工具自身缓存和网络决定何时显示，不是服务器主动推送。
- 每次轮转搜索 GitHub 的 26 个 iOS 相关主题、关键词和用途分区，检查上游许可证、来源、Stars、稳定版、IPA 直链，自动生成 [新发现候选](discovered.json)。未知/有风险项目不直接进入下载源；人工核对后可加入 `catalog.json`，**合格陌生发布者也可无人值守自动收录**：原始非 Fork 的成熟 iOS 开源仓库（至少 100 Stars，且按热度对应 ≥180/365/730 天项目历史）、明确低风险用途、上游自有软件源清单（默认分支、同仓库专用发布分支或同仓库 Release 中的清单）与同一稳定 Release 的原始 IPA、大小/版本/SHA-256 一致，再通过实际下载和基本隐私能力检查方可自动加入。高风险、来源或权限不明确者仅列候选报告；每轮最多自动验证 5 个新发现项目。公开项目搜索每轮查询 6 个分区、每页 50 条，游标轮转分页最多 20 页；[发现队列与游标状态](crawl-state.json) 持久保存，未处理项目不会丢失。每轮最多检查 60 个候选、轮转复查 100 个已收录应用，最多进行 45 次完整包检查且总下载量不超过约 1.5 GB，超过限额的顺延，已验证目录不被覆盖。目录在官方稳定 IPA 可用的范围内持续扩张，不承诺固定总数或收录 Cydia 的系统修改包。拒绝砸壳、破解、越狱、绕过安全限制、不明确来源、测试版和非 iOS 设备包。不会调用任何 AI 服务。
- 仅链接 GitHub 官方 Release assets，校验 HTTPS、实际下载 Range、ZIP 文件头、字节数、官方包内 Info.plist 的 Bundle ID 和目标平台、新文件完整 SHA-256、存在主程序。图标也实际读取文件头验证。自动新增项目还检验包内隐私声明、后台模式、扩展类型与配置描述文件等基础风险信号（并非完整代码或恶意软件审计）。校验失败进入报告；临时网络异常只保留此前验证过的记录，拒绝空目录覆盖。
- 初始图标和版本依据上游源代码/Release API 核对；首次成功运行 Actions 后以 IPA 内部真实元数据为准。如果某个版本未能验证，就不会声称它已通过测试。
- [核验报告](verification.json) 包含每个成功核验的下载状态、文件长度、Bundle ID、实际构建版本、SHA-256 及失败项。
- GitHub Runner 用公开仓库的官方免费 Actions 计划和系统提供的 `GITHUB_TOKEN`；无需另外付费，不使用用户 API Key。
- 若 GitHub 在所在网络不可达，应用库也无法确保下载；本项目不承诺网络速度、不提供代理。

## 兼容格式依据

[全能签官方](https://sign.nuosike.com/signall) 介绍开发者软件源；兼容字段参考 [公开的全能签源码及其 JSON API 示例](https://github.com/XooUooX/iOS_AppStore#1-获取应用列表)，全能签使用 `name / message / identifier / sourceURL / apps` 与条目 `type: 1 / lock: 0 / versionDate / versionDescription / downloadURL / iconURL / size`。对传统 AltStore 格式参考 [官方文档](https://faq.altstore.io/developers/make-a-source)。

## 许可与安全

软件及图标版权归各自上游维护者。索引仅引用公开 Release 下载和原始图标地址，许可与代码在每条的 repository/license 字段。项目不储存或分发二次加工的 IPA 文件。任何下载仍需遵守上游许可和当地法律。所有源网址都不是 Apple 或 GitHub 官方商店，本项目没有获得这些公司背书。请自行核对上游权限说明并只使用你有权使用的应用、证书和内容。

软件源兼容性需要在实际 iPhone 客户端最终确认，本仓库不会冒充已经完成实体设备安装测试。

## 支持项目 / Support this project

如果这个项目为你节省了时间、解决了实际问题，欢迎自愿请维护者喝杯咖啡，支持项目后续工作，包括官方 IPA 发现、来源校验、下载检查与软件源维护。每一份鼓励都能让持续维护多一份动力。

| 支付宝 | 微信支付 |
| :---: | :---: |
| <a href="https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/alipay.jpg"><img src="https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/alipay.jpg" alt="支付宝自愿赞赏二维码" width="180"></a> | <a href="https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/wechat.jpg"><img src="https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/wechat.jpg" alt="微信自愿赞赏二维码" width="180"></a> |
| [查看原图](https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/alipay.jpg) | [查看原图](https://raw.githubusercontent.com/qjw951215-collab/Solar-Multi-Model-MCP/main/docs/assets/support/wechat.jpg) |

**赞赏完全自愿。** 本仓库现有免费功能和使用方式保持不变，是否赞赏不影响下载、订阅或更新，也不承诺额外服务。感谢每一位使用、反馈和支持此项目的朋友！

欢迎 Star 或通过 [Issues](https://github.com/qjw951215-collab/GitHub-IPA-Source/issues) 提交问题；请不要附上账号、密码或私有订阅地址。
