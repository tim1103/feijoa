# Feijoa

> **Feijoa**（费约果）是一个面向 Windows 10 教室电脑的静默部署工具。
> 名字取自一种冷门水果，与功能无关，仅作项目代号——它就是一个"无意义的单词"。

一个 exe 搞定教室电脑的 Edge 接管与希沃助手部署：除一次系统 UAC 确认和一个极简提示窗外，全程无窗口；所有步骤写入同目录的 `run-log.txt`。

---

## 功能

程序按顺序执行 7 步：

| 步骤 | 内容 |
|---|---|
| 1/7 | 删除桌面上名称含"双核浏览器 / 双核"的 `.lnk`（当前用户桌面 + 公共桌面），不影响希沃 / Seewo / IWB 快捷方式 |
| 2/7 | 后台拉起 Edge 自动更新（不等待） |
| 3/7 | 将 `.html` / `.htm` 文件关联到 Microsoft Edge（全自动） |
| 4/7 | 设置 Edge 为默认浏览器（`http` / `https` 协议关联到 `MSEdgeHTM`） |
| 5/7 | 在桌面创建 Microsoft Edge 快捷方式 |
| 6/7 | 静默安装 `D:\ChromeCoreDownloads\SeewoIwbAssistant_0.0.3.1309.exe`（`/S`，等待完成） |
| 7/7 | 静默卸载 `C:\Program Files (x86)\Seewo\ResidentSideBar\Uninstall.exe`（`/S`，等待完成后退出） |

安装与卸载都**等待进程真正退出**才继续 / 退出，避免"点了就走"导致半装半卸。

### 交互窗口

运行时弹出一个 **400×200、屏幕居中**的 Win32 自绘窗口，显示"执行中……"和一个"确定"按钮。点击"确定"（或右上角 ×）**只隐藏窗口，不终止任务**，部署在工作线程中继续，直到安装、卸载全部完成才整体退出。

---

## 快速使用

1. 把 `deploy_runner.exe` 放到目标机器。无需任何附加文件——运行时库已静态链接，不依赖 `SetUserFTA.exe` 或任何第三方 DLL。
2. 确认安装包存在：`D:\ChromeCoreDownloads\SeewoIwbAssistant_0.0.3.1309.exe`。
3. 双击运行，UAC 提示点"是"（系统强制，无法消除）。
4. 出现提示窗后点"确定"即可，程序在后台继续。
5. 程序自动退出后，查看同目录的 `run-log.txt` 确认结果。

---

## 日志

`run-log.txt` 生成在 **exe 同目录**，UTF-16LE 带 BOM（记事本可直接打开），追加模式保留历史。

格式：

```
[YYYY-MM-DD HH:MM:SS][级别] 内容
```

级别：`INFO`、`STEP`、`WARN`、`ERROR`。每一步的开始、关键结果、失败原因（含 `err=` 错误码）都会记录，便于现场排查。

---

## 技术实现

- **零窗口**：编译为 Windows GUI 子系统（PE `Subsystem=2`，无控制台）；所有子进程用 `CREATE_NO_WINDOW` + `SW_HIDE` 启动。
- **管理员权限**：内嵌 `requireAdministrator` manifest。
- **零依赖**：运行时库静态链接，仅调用 Windows 自带 DLL（KERNEL32 / ADVAPI32 / SHELL32 / SHLWAPI / USER32 / GDI32 / OLE32 / MSVCRT）。
- **线程架构**：主线程跑 Win32 消息循环，工作线程执行部署；点"确定"只 `ShowWindow(SW_HIDE)`，不终止后台任务。
- **文件关联 / 默认浏览器**：内置 UserChoice Hash 算法（MD5 + 双重校验和混淆 + Base64），不依赖外部工具。写入前先夺取键所有权、重置 DACL、清除当前用户的 Deny ACE，再写入 `ProgId` 与 `Hash`。算法参考 Firefox `WindowsUserChoice.cpp` 与 PS-SFTA，并用权威测试向量 `zwoOlG0TtaA=` 校验通过。URL 协议与文件扩展名复用同一套算法，仅注册表路径与拼接首段不同。
- **适用范围**：Windows 10 1709 及以上；已在 19045.3324（22H2）真机验证通过。

---

## 从源码编译

需要 Linux + `mingw-w64` 交叉编译工具链：

```bash
sudo apt-get install mingw-w64
sh build.sh
```

`build.sh` 会先用 `windres` 把 `app.manifest` 编译进资源，再用 `x86_64-w64-mingw32-g++ -mwindows -static` 编译链接，输出 `deploy_runner.exe`。

---

## 文件清单

| 文件 | 说明 |
|---|---|
| `deploy_runner.exe` | 主程序（最终交付物） |
| `deploy_runner.cpp` | 全部源码 |
| `build.sh` | 编译脚本 |
| `app.manifest` | 管理员提权 manifest |
| `resource.rc` | 资源脚本（嵌入 manifest） |
| `README.md` | 本文档 |
| `run-log.txt` | 运行时自动生成，不在发布包内 |

> 早期探讨组策略方案时生成的 `DefaultAssociations.xml` 与 `组策略部署说明.txt` 仍保留在工作目录，但当前全自动版本**不需要**它们，也未包含在发布包内。

---

## 已知限制

1. **UAC 弹窗**：exe 带 `requireAdministrator`，双击必然弹一次 UAC，这是 Windows 强制行为，无法在程序内消除。若通过已提权的计划任务启动则连 UAC 也不会出现。
2. **UCPD.sys**：部分 Win10 1903+ 的后续更新（如 19045.4046 / KB5034763 起）引入内核级 UserChoice 保护，会拦截程序化写入。本方案针对无 UCPD 的环境（如 19045.3324）；若设备已更新到带 UCPD 的版本，需改用组策略 / 默认关联 XML 方案。
3. **路径固定**：安装包与卸载程序路径写死在源码中，变更需修改 `deploy_runner.cpp` 后重新编译。
4. **卸载程序缺失**：若目标路径没有 `Uninstall.exe`，日志记一条 WARN 并跳过，不阻塞退出。

---

## 名字由来

**Feijoa**（费约果，*Acca sellowiana*）是一种原产南美、果肉芳香的冷门水果。它和这个部署工具没有任何关系，只是被选作代号——一个听起来有点意思、但没有实际含义的词。
