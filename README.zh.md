# 权限透视（Permission Lens）— 装之前，先看它能碰你什么

插件是以你的权限运行的代码，而 npm 只给你一段简介，不会给能力清单。权限透视静态读取已发布的代码，出一张能力卡：读写哪些文件、读哪些环境变量、请求哪些域名、会不会起子进程、会不会执行动态代码，每一项都带文件名和行号。它从不运行被检查的插件。

## 安装

```bash
dsh plugin --profile web add @liuhange/dsh-permit
```

装好之后直接用一句话问，或者敲斜杠命令：

- `/permit`  打印已装插件的能力卡
- 或者直接说需求，让模型调用工具

## 它给你什么

- 能力卡带加权结论（无/低/中/高），每条判断都有文件名与行号证据。
- 精度守卫，避免误报：正则的 `.exec()` 不算起子进程，`function truncate(` 定义不算截断文件。
- 审计本机已装插件的实际能力，并提供可增删、可复查的黑名单。
- 同一 file:line 只计一次，分数反映代码本身而不是重复次数。

## 模型可调用的工具

| 工具 | 作用 | 风险 |
| --- | --- | --- |
| `permit_card` | 按包名或目录输出能力卡 | R0 read-only |
| `permit_audit` | 审计已装插件，并标出命中黑名单的包 | R0 read-only |
| `permit_block` | 增删或列出黑名单 | R1 local write |

## 你可以敲的命令

| 命令 | 作用 |
| --- | --- |
| `/permit` | 打印已装插件的能力卡 |
| `/permit-block` | 管理黑名单 |

## 实际输出长这样

```text
## dsh-explain@0.1.0

capability verdict: MEDIUM (weighted score 5)
static analysis of 35 files (152 KB of code); nothing was executed

capabilities:
- `files:write` — writes or deletes files (8)
- `env:read` — reads environment variables (20)
- `files:read` — reads files (30)
```

## 兼容性

- `dsh` >= 0.2.2-rc.5 < 0.3.0，实测版本 0.2.2-rc.5；Node >= 20。
- 以 DSH bundle 形式发布（`dsh.bundle.patch` + `cordis.patch.yml`），`--dump-config` 里能看到 `# == @liuhange/dsh-permit` 这一层。
- MIT。不要账号、不发遥测、没有后端、也不要求自己的 API key：用 DSH 已配好的模型。

## 安全与数据

只做静态分析：只读文件，从不执行被检查的插件。不联网。

## 限制

静态分析看不穿动态分发：由变量拼出的域名、运行时才拿到的代码都不会被列出。低分只代表"已发布的文件里没找到"，不等于"证明安全"。

---

[English README](./README.md) · 其他插件：[dsh-doctor](../dsh-doctor) 等本套十件
