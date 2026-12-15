# 纯净度评分实现计划（简版，2026-12-15）

规格：docs/superpowers/specs/2026-12-15-purity-score-design.md

- [x] 新增 `purity.py`：`score_node` 纯函数评分、`check_dnsbl`/`reverse_dns` 网络探针（超时、异常安全、24h 线程安全缓存）、`rank_candidates` 三种选线策略、`exit_is_impure` 保守出口判定。
- [x] `vpngate_manager.py`：富集流程计算纯净分、配置项与迁移、state 暴露、update_settings 校验、自动选线改走 rank_candidates、出口纯净验证防循环、反代 Origin 修复。
- [x] 内嵌 UI：纯净徽标、只看纯净住宅筛选、排序选择、设置项、详情与出口纯净分；`node --check` 验证 JS 语法。
- [x] 打包清单带入 purity.py（Dockerfile、install.sh、scripts/build_release_archives.py）。
- [x] `tests/test_purity.py`：评分分支/clamp/等级、DNSBL mock、选线排序与放宽、出口判定、Origin 校验。
- [x] 全量测试：`python3 -m unittest discover -s tests`（本机无 pytest）。
- [ ] 推送 fork / 部署 HK 验证真实节点分数分布（不在本次范围）。
