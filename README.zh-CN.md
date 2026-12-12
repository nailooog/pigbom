<div align="center">

<img src="public/brand/og.png" alt="Pig BOM" width="720" />

# Pig BOM

[English](README.md) · [**简体中文**](README.zh-CN.md)

**软件物料清单，完全在浏览器中运行。**

[![License: MIT](https://img.shields.io/badge/license-MIT-17161a.svg)](LICENSE)
[![Deploy](https://github.com/nailooog/pigbom/actions/workflows/deploy.yml/badge.svg)](https://github.com/nailooog/pigbom/actions/workflows/deploy.yml)
[![Live](https://img.shields.io/badge/live-nailooog.github.io%2Fpigbom-e98a9e.svg)](https://nailooog.github.io/pigbom/)
[![Client-side](https://img.shields.io/badge/processing-100%25%20client--side-e98a9e.svg)](#隐私)
[![Ecosystems](https://img.shields.io/badge/ecosystems-19-17161a.svg)](#支持的生态系统)
[![Languages](https://img.shields.io/badge/languages-20-17161a.svg)](#多语言)

**在线演示：[nailooog.github.io/pigbom](https://nailooog.github.io/pigbom/)**

上传源码压缩包或项目文件夹，即可获得覆盖 19 个包生态系统的完整依赖清单，
并与每日更新的离线漏洞库进行匹配。无需上传服务器，无需账号，无需后端。

</div>

---

## 核心特性

- **数据不出浏览器。** 压缩包以流式方式解压，清单文件在 Web Worker 池中解析，物料清单内容不会被上传；唯一的网络请求是读取公开的漏洞数据库。
- **19 个生态系统，一份 BOM。** 覆盖 Node.js、Python、Go、Rust、Java、.NET、Ruby、PHP、Dart、Swift、Elixir、Objective-C/CocoaPods、C/C++（Conan、vcpkg）、R、Haskell、Lua、Conda 以及松散清单文件，支持混合多种语言与生态的 monorepo。
- **内置安全情报。** 在浏览器本地匹配 8 个漏洞源提供的 CVE/GHSA，覆盖 13 个有 OSV 数据的包生态系统，给出修复版本、CVSS、CWE 与来源链接；数据库通过 GitHub Actions 每日刷新。
- **端侧漏洞翻译。** 在 Chromium 内核浏览器中，可调用浏览器内置的离线翻译模型将漏洞标题与详情翻译为界面语言，支持原文/译文切换并本地缓存；漏洞文本不会离开设备。
- **命令行工具。** 同一套引擎可在 Node.js 中无头运行：扫描目录/压缩包、导出 CycloneDX/SPDX/CSV、离线匹配漏洞，并可按严重级别让 CI 失败——见 [docs/CLI.md](docs/CLI.md)。
- **树状 + 表格视图。** 依赖树遵循真实的 lockfile 依赖关系，虚拟化表格在数万组件的项目中依然流畅。
- **标准 SBOM 导出。** 支持 CycloneDX 1.5、SPDX 2.3、CSV 与原生 JSON，包含 purl、哈希、许可证、作用域与依赖关系。
- **20 种语言、明暗主题。** 完整本地化并支持 RTL；主题跟随系统并可手动切换。
- **性能优先。** 流式解压、Web Worker 解析、按需分片加载漏洞数据、IndexedDB 缓存以及虚拟化渲染。

## 界面截图

| 扫描入口 | 组件清单 |
| --- | --- |
| ![首页](docs/screenshots/home-light.png) | ![组件树](docs/screenshots/workspace-tree-light.png) |

| 漏洞面板 | 深色模式 |
| --- | --- |
| ![漏洞](docs/screenshots/vulnerabilities-dark.png) | ![深色工作区](docs/screenshots/workspace-tree-dark.png) |

| 表格视图 | 数据来源 |
| --- | --- |
| ![表格](docs/screenshots/workspace-table-light.png) | ![数据来源](docs/screenshots/sources-dark.png) |

| 移动端 | 阿拉伯语（RTL） |
| --- | --- |
| ![移动端](docs/screenshots/home-mobile-light.png) | ![阿拉伯语 RTL](docs/screenshots/home-ar-rtl.png) |

## 快速开始

需要 Node.js 22.12 或更高版本。

```bash
npm ci
npm run dev      # http://127.0.0.1:5173/
```

项目自带一个多生态系统示例工程（`public/samples/demo-project.zip`），可在首页直接体验。仓库内提交了种子漏洞库，离线即可查看安全结果；执行 `npm run data:seed` 可从在线源刷新。

生产构建：

```bash
npm run build    # 输出到 dist/，默认 base 路径为 /pigbom/
npm run preview
```

## 命令行工具（CLI）

同一套扫描、SBOM 导出与漏洞匹配引擎可在不打开浏览器的情况下运行（Node.js 22.12+）：

```bash
npm ci
npm run cli:build                    # 构建 dist-cli/pigbom.mjs
node dist-cli/pigbom.mjs scan ./my-project

# 开发时按需构建并运行
npm run cli -- scan ./service.zip --format cyclonedx -o sbom.cdx.json

# CI 场景：出现高危/严重漏洞时退出码为 3
node dist-cli/pigbom.mjs scan . --offline --fail-on high

# 一次性下载完整离线库，之后可完全离线扫描
node dist-cli/pigbom.mjs db update
node dist-cli/pigbom.mjs scan . --offline
```

构建后执行 `npm link` 可获得全局 `pigbom` 命令。输出格式：`text`（默认）、
`json`（BOM + 完整漏洞匹配）、`cyclonedx`、`spdx`、`csv`。全部参数、数据库解析顺序与
退出码见 [docs/CLI.md](docs/CLI.md)。

## 支持的生态系统

| 生态系统 | 清单与锁文件 |
| --- | --- |
| npm | `package.json`、`package-lock.json` v1–v3、`npm-shrinkwrap.json`、`yarn.lock`、`pnpm-lock.yaml`、已安装的 `node_modules` |
| PyPI | `requirements.txt`、`poetry.lock`、`Pipfile.lock`、`pyproject.toml`、`uv.lock`、已安装的 `dist-info` |
| Go | `go.mod`、`go.sum` |
| Cargo | `Cargo.lock`、`Cargo.toml` |
| Maven | `pom.xml`、`gradle.lockfile`、Gradle 构建脚本 |
| NuGet | `packages.lock.json`、`packages.config`、`*.csproj` |
| RubyGems | `Gemfile.lock`、`Gemfile` |
| Composer | `composer.lock`、`composer.json` |
| CocoaPods / Swift | `Podfile.lock`、`Package.resolved` |
| Dart / Elixir | `pubspec.lock`、`pubspec.yaml`、`mix.lock` |
| Conan / vcpkg | `conan.lock`、`conanfile.txt`、`vcpkg.json` |
| R / Haskell / Conda / LuaRocks | `renv.lock`、`stack.yaml.lock`、`cabal.project.freeze`、`environment.yml`、`luarocks.lock` |

物料清单覆盖全部 19 个生态系统标识；漏洞匹配覆盖有 OSV 数据的 13 个生态系统：
**npm、PyPI、Go、Cargo、Maven、NuGet、RubyGems、Composer、Pub、Hex、Swift、CRAN 与 Hackage**，
并叠加 NVD 的 CVSS/描述富化；CocoaPods、Conan、LuaRocks、vcpkg 与 conda 仅做清单收集。

## 多语言

界面内置 20 种语言：英语、简体中文、繁体中文、日语、韩语、西班牙语、法语、德语、巴西葡萄牙语、俄语、意大利语、荷兰语、土耳其语、越南语、泰语、印度尼西亚语、波兰语、乌克兰语、阿拉伯语（RTL）与印地语。语言包按需懒加载，使用 `Intl` 进行数字/日期格式化，遵循 CLDR 复数规则，并会记住用户选择。

漏洞原文为英文。在提供内置端侧翻译 API 的浏览器（Chrome/Edge）中，漏洞详情抽屉可按需将摘要与详情翻译为当前语言，自动保留代码块，并在本地缓存译文，再次打开即时显示。

## 漏洞情报

每日同步任务从 **OSV.dev**、**NVD**、**GitHub Advisory Database**（通过 OSV 别名）、
**RustSec**、**Go vulnerability database**、**PyPA advisory database**、
**RubySec** 与 **FriendsOfPHP security advisories** 收集漏洞公告，归一化为 OSV 兼容记录，
按 CVE/GHSA 别名去重，并发布为 GitHub Release 中的分片离线数据库；部署流程会在构建前下载最新数据库。

浏览器只会请求当前 BOM 涉及的生态系统与包名分片，缓存到 IndexedDB，并使用各生态系统对应的版本比较器（semver、PEP 440、Maven、RubyGems、NuGet、Composer 等）在本地完成匹配。

详见：[docs/vulnerability-data.md](docs/vulnerability-data.md)。

## 隐私

Pig BOM 没有后端、埋点或遥测。上传的文件、解析出的清单与生成的 BOM 只保留在浏览器内存中，关闭标签页即丢弃。仅主题、语言等偏好保存在 `localStorage`。

端侧漏洞翻译通过浏览器内置翻译模型完成：漏洞文本完全在本地处理，不会发送给 Pig BOM 或任何第三方。首次使用某种目标语言时，浏览器可能会下载对应的语言包，之后即可完全离线翻译。

## 部署

站点托管在 GitHub Pages，由 GitHub Actions 每日刷新。Fork 配置、工作流行为、自定义 base 路径与密钥设置见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

## 开发

```bash
npm run dev          # 开发服务器
npm run typecheck    # 严格 TypeScript 类型检查
npm test             # 引擎、匹配与爬虫测试
npm run build        # 生产构建
npm run crawl        # 本地运行漏洞爬虫
npm run data:build   # 重建分片数据库
npm run i18n:check   # 多语言完整性检查
npm run icons:fetch  # 重新生成内置图标数据
```

架构设计、性能取舍与扩展点见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 性能基准

项目内置可复现的基准测试，对固定版本的真实开源项目运行 [`npm run bench`](benchmarks/README.md)。
基准会下载并校验发布归档，通过生产引擎测量扫描与漏洞匹配耗时，并用 29 个带已知漏洞的真实
包版本验证检测能力，另可运行浏览器端到端基准。

| 项目 | 固定版本 | 组件数 | 扫描中位数 |
| --- | --- | ---: | ---: |
| Vite（pnpm monorepo） | v8.4.2 | 168 | 2061 ms |
| Pipenv（Pipfile.lock） | v2026.12.6 | 121 | 619 ms |
| Prometheus（Go + npm） | v3.17.0 | 2136 | 2121 ms |
| Tokio（Rust） | tokio-1.54.2 | 202 | 184 ms |
| fastlane（Ruby） | 2.243.0 | 168 | 1879 ms |
| 示例工程（多生态） | 内置 | 111 | 44 ms |

汇总：**76.5 MiB 真实归档 → 2,946 个唯一组件，总扫描耗时约 7.2 s**；对离线数据库匹配得到
**517 条漏洞，耗时约 1.0 s**；检测回归集为 **29/29 个真实包，干净版本 0 误报**。
环境信息、完整表格、浏览器指标与基线/回归流程见 [benchmarks/README.md](benchmarks/README.md)。

## 许可证

[MIT](LICENSE)。第三方图标、字体与漏洞数据的署名信息见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
