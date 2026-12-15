# 纯净度评分与自动选线设计（2026-12-15）

## 目标

在节点列表中给每个 VPNGate 节点计算 0–100 纯净分，自动连接时优先挑住宅、干净、没被滥用的节点；全部使用免费数据源，不需要 API key。

## 评分（purity.py）

- 基础分 50。
- 住宅 IP 按置信度 high/medium/low 分别 +30/+22/+12；移动网 +25；未知 ±0；机房 -40。
- `is_proxy` -35，`is_hosting` -30（可与机房类型叠加，总分 clamp 到 0–100）。
- 会话数 ≤5 加 10、≤20 加 5、>20 扣 5、>50 扣 15（用的人多视为被滥用）。
- 带宽与 VPNGate 评分各最多 +5（对数分档）。
- DNS 黑名单（zen.spamhaus.org、bl.spamcop.net、dnsbl.sorbs.net）命中每个 -25，上限 -50；查询失败（包括 Spamhaus 拒绝公共解析器）一律当未命中，不误扣。
- 反向 DNS 像宽带接入 +5，像机房 -10。
- 等级：≥85 纯净、≥70 良好、≥50 一般、<50 差。`purity_reasons` 给出中文扣分/加分依据。
- DNSBL/rDNS 结果按 IP 缓存 24 小时，线程安全，带超时，异常安全。

## 集成

- `IP_ENRICHMENT_FIELDS` 增加 purity_score/purity_label/purity_reasons/purity_checked_at，随现有 IP 富集流程（8 个一组、4 并发探针）计算并合并，出口 IP 同样评分。
- 配置新增 `purity_min_score`（默认 70）与 `purity_strategy`（默认 `purity`，可选 `balanced`/`speed`），在 `load_ui_config` 迁移归一化、state 暴露、`update_settings` 校验保存。
- 自动选线（`auto_switch_node`、`connect_first_verified`）统一走 `purity.rank_candidates`：
  - purity：先过门槛、再 ≥50、再已评分、未评分最后；档内纯净分降序、延迟升序。无合格节点时逐档放宽，不会连不上。
  - balanced：0.6×纯净分 + 0.4×(延迟分与带宽分均值)。
  - speed：原延迟优先。
  - 手动连接、fixed_ip/favorites/fixed_region 现有规则优先，不受纯净门槛限制。
- 出口验证保守触发：出口明确为 hosting/proxy 或纯净分 <40 才自动换节点；同一节点只因纯净问题切换一次，连续上限 3 次，fixed_ip 不切换，unknown 不误杀。

## 界面

- 节点行显示纯净分徽标（按等级配色），title 与详情显示评分依据；出口信息行显示纯净分。
- 筛选栏新增「只看纯净住宅」（纯净分 ≥70 且住宅/移动）与排序选择（默认/纯净度优先/延迟优先）。
- 代理设置新增最低纯净分与选线策略，保存走现有 update_settings。

## 反代 Origin 修复

`uses_https` 在 `UI_TRUST_LOOPBACK_PROXY=1` 时信任 `X-Forwarded-Proto: https`，不再要求反代在 loopback（外部 OpenResty/Lucky 终止 HTTPS 的场景）；Origin 的 host/port 仍校验，跨站请求仍拒绝。

## 非目标

- 不接付费 IP 情报 API；分数为启发式，不保证解锁流媒体或通过网站风控。
- 本分支不推送、不部署，部署前需在真实节点分布上核对分数。
