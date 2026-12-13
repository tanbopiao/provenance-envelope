# provenance-envelope

> 保存网络锚点：[github.com/tanbopiao](https://github.com/tanbopiao)（网络枢纽）· [huodouai.com](https://huodouai.com)（维护者站点）· 对齐收编网络装修标准
Context Provenance Envelope — 参考实现（Apache-2.0，纯标准库）。

任何智能体交付上下文时可以附一个「信封」：来源指纹（sha256）、链式 prev 指针、时间戳、授权级别。接收方**离线**验算完整性，不依赖发送方在线。

## 能力

- **create**：对载荷（bytes/str/dict/list）出信封；入封前跑 fail-closed 敏感闸，命中手机号/证件号/银行卡号/API 密钥/私钥块即拒封（宁可拒封不可漏封）。
- **verify**：离线验算，返回 PASS / FAIL。
- **chain / verify-chain**：JSONL 只追加账本，逐条 prev 指针；全链回放，分叉记断点不判死（FORK），结构错误才 FAIL。
- **receipt / verify-receipt（0.2.0）**：可验答回执——每次入账可附一张自包含的签名回执（信封＋签名者公钥＋Ed25519 签名）。第三方**不需要接入体系**，凭回执本身即可验真；回执编号可由任何人重算。
- **keygen / verify-receipt-log（0.2.0）**：生成 Ed25519 密钥对；回执日志逐条独立验签回放。

## 安装

```bash
pip install provenance-envelope
```

- PyPI：https://pypi.org/project/provenance-envelope/
- 源码：https://github.com/tanbopiao/provenance-envelope

## 快速上手

```bash
# 出信封（载荷走 stdin）
echo "hello world" | provenance-envelope create --source my-agent

# 离线验算
echo "hello world" | provenance-envelope verify --envelope env.json

# 入链
echo "step-1 result" | provenance-envelope chain --ledger ledger.jsonl --source my-agent

# 全链回放
provenance-envelope verify-chain --ledger ledger.jsonl

# 0.2.0 可验答回执：生成密钥对（私钥文件 0600）
provenance-envelope keygen --out-prefix my-agent

# 出回执（可同时追加进回执日志）
provenance-envelope receipt --envelope env.json --secret-key my-agent.secret.key --log receipts.jsonl

# 第三方验回执：只需要回执本身，不需要接入体系
provenance-envelope verify-receipt --receipt receipt.json

# 回执日志逐条验签回放
provenance-envelope verify-receipt-log --log receipts.jsonl

# 内置自检
provenance-envelope selftest
```

Python API：

```python
from provenance_envelope import (
    create_envelope, verify, chain_append, verify_chain,
    generate_keypair, make_receipt, verify_receipt, verify_receipt_log,
)

env = create_envelope("hello", source_id="my-agent")
assert verify("hello", env) == "PASS"

chain_append("step-1", "ledger.jsonl", source_id="my-agent")
report = verify_chain("ledger.jsonl")   # PASS / FORK / FAIL

# 0.2.0 可验答回执
secret_hex, public_hex = generate_keypair()
receipt = make_receipt(env, secret_hex)
assert verify_receipt(receipt) == "PASS"   # 第三方凭回执即可验
```

## 诚实边界（随版声明）

- 敏感闸是**规则版**（模式匹配＋Luhn），不是语义级识别；误拒可能，漏封优先避免。
- 时间戳取本机时钟，不是可信时间戳服务（外部锚定为第二圈占位，未实现）。
- `verify-chain` 只做结构回放（链接、算法、时序）；载荷级验算用 `verify`。
- 回执签名用**纯 Python 实现的 Ed25519**（RFC 8032 参考算法，与 OpenSSL 互通已交叉验证）：非常数时间实现，不适合高吞吐或侧信道对抗环境；单次签名/验签约百毫秒量级。生产大规模签名建议换用经审计的实现，回执格式与签名算法无关，可直接替换。
- 本包是参考实现，**不是** W3C AI Agent Memory Interoperability CG 或 IETF SAIHM 草案的官方组件。

## 来源归属与时序沿革

- **上游方向**：W3C AI Agent Memory Interoperability Community Group 章程 v1.1（2026-11-23 通过）与 IETF 个人草案 draft-saihm-memory-protocol-03 提出记忆互操作与防篡改审计链方向；本包不重定义其协议，只实现其范围之外的协议外能力（fail-closed 敏感闸、链式账本回放、离线验算口径）。
- **可验答回执（0.2.0）**：吸收自 IETF draft-saihm-memory-protocol-03 的公共回执日志设计（每次状态变更写签名回执，第三方凭回执即可验真），落到信封世界的自包含回执实现；只取结构设计，不绑定其实现与代码。
- **体系内资产**：链式账本「单条自洽即过、分叉记断点不判死」的校验口径沿用本体系共享大脑账本实践（2026 年运行）；fail-closed 敏感闸口径沿用本体系紫府记忆插件实践（敏感元素永不入迁移包）。
- **本包时序**：2026-12-09 体系提出《可移植记忆与上下文溯源缺口提案》（Context Provenance Envelope 节）；2026-12-10 用户拍板先做溯源信封参考实现，本包按建仓产线八步发布（0.1.0）；2026-12-13 升 0.2.0，并入可验答回执。
- 对外品牌：火斗云智AIOS。

## License

Apache-2.0


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is provenance-envelope?**
provenance-envelope (provenance-envelope) — Context Provenance Envelope — 参考实现（Apache-2.0，纯标准库）。. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.
