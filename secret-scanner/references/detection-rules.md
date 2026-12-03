# 检测规则与判定边界

本文件是 `scripts/scan_secrets.py` 所用规则的权威说明。修改规则前先读这里，确保脚本与说明一致。

## 扫描范围

- 只扫描用户明确指定的**单个目录**，不向上或向外扩散。
- 默认跳过这些目录名（不区分大小写匹配目录名本身）：`.git`、`node_modules`、`.venv`、`venv`、`__pycache__`、`.idea`、`.vscode`、`dist`、`build`、`out`、`target`、`.next`、`.cache`、`.pytest_cache`、`.mypy_cache`、`.tox`、`coverage`、`vendor`。
- 符号链接一律跳过，不跟随。
- 超过 2 MiB 的文件、二进制文件跳过并计数，不读内容。
- 单行超过 2000 字符时跳过该行，防止压缩代码刷屏。
- 结果上限 500 条命中、20000 个文件；触顶时报告标记 `hit_limit`，视为**部分结果**，不得当作完整扫描下结论。

## 分级标准

| 级别 | 含义 | 处理优先级 |
|---|---|---|
| critical | 可直接使用的凭据或私钥：AWS Key、GitHub Token、sk-* API Key、Slack Token、Stripe Key、私钥块 | 立即处理，先轮换再清理 |
| high | 高价值凭据或强身份信息：Google API Key、通用密钥赋值、数据库连接串、身份证号 | 尽快处理 |
| medium | 需要上下文判断：JWT、Bearer Token、手机号 | 人工确认是否真实 |
| low | 环境线索：邮箱、内网 IP | 结合项目性质判断，可能是公开信息 |

## 检测类型

脚本内置以下规则，规则 ID 与报告中的 `rule` 字段一致：

- `AWS_ACCESS_KEY`：`AKIA` 开头的 20 位 access key id
- `GITHUB_TOKEN`：`ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` 开头的 token
- `OPENAI_KEY`：`sk-` 开头的长密钥
- `SLACK_TOKEN`：`xoxb-` / `xoxa-` / `xoxp-` / `xoxr-` / `xoxs-` 开头
- `GOOGLE_API_KEY`：`AIza` 开头的 39 位 key
- `STRIPE_KEY`：`sk_live_` / `rk_test_` 等
- `PRIVATE_KEY_BLOCK`：PEM 私钥头
- `JWT`：三段式 `eyJ...` token
- `GENERIC_SECRET_ASSIGN`：`api_key=`、`password:`、`client_secret` 等赋值
- `BEARER_TOKEN`：Authorization 头中的 Bearer 值
- `DB_CONNECTION_STRING`：带账号密码的数据库连接串
- `CHINA_MOBILE`：中国大陆手机号
- `CHINA_ID`：18 位身份证号
- `EMAIL`：邮箱地址
- `INTERNAL_IP`：10./172.16-31./192.168. 内网地址

## 误报排除（必须遵守）

1. **占位符不算命中**：含 `your_`、`example_key`、`sample_key`、`placeholder`、`dummy`、`fake`、`changeme`、`replace`、`todo`、`xxxxxx`、`${`、`{{`、`***`、`<`、`>` 等的匹配值一律不报。
2. **不要把 `example` 当通用占位标记**：真实工作邮箱可能落在 `example-corp.com` 之类域名上，把 `example` 一刀切排除会漏报真实隐私。只对 `example_key`、`example_token` 这类明确的凭据占位形式排除。
3. **文档中的反例不算生产风险**：README、测试说明里演示用的假值必须人工复核，不直接认定为泄露。
4. **脱敏优先**：报告里的 `snippet` 只保留首尾各 2 字符，中间用星号。**任何时候都不得在对话、日志、提交信息里还原或输出完整匹配值。**
5. **密钥文件名只报名字**：`.env`、`id_rsa`、`*.pem`、`*.key`、`credentials*`、`service-account*.json` 这类文件只列出路径，不读取内容，避免把整文件内容暴露出来。
6. **低级别不等于安全**：邮箱和内网 IP 单看正常，但和真实密钥一起出现时说明是生产配置，应整体提高警惕。

## 已知边界

- 正则规则只能发现**模式化**的凭据，无法发现自定义格式的密钥、编码后的密钥或拆散存放的密钥。
- 扫描结果为空**不等于**确认没有敏感信息，只能说"未发现已知模式"。报告中必须保留这一限定。
- git 历史中的泄露不会被本脚本发现。加入 `.gitignore` 只能阻止未来提交，不能清除已有提交历史。
- 需要检查历史提交时用 `git log -S` / `git log -G` 等 Git 自带能力，并明确告知用户：历史清理涉及改写提交，属于高风险操作，必须单独确认。

## 处理建议模板

对每条 critical / high 命中，按此顺序给建议：

1. **先轮换**：到对应平台撤销或重置该凭据，因为一旦进入过工作区就视为可能已泄露。
2. **再清理**：从源码中移除硬编码值，改为从环境变量或密钥管理服务读取。
3. **补防护**：把对应文件加入 `.gitignore`（可参考 `assets/gitignore-template.txt`）。
4. **查历史**：确认该值是否曾被提交；若已提交，单独说明改写历史的必要性和风险，等用户确认后再动。
