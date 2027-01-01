# XBoard SubGate 风险轮换插件源码

可审计 PHP 源码位于 `SubgateRiskRotation/`，发布包由该目录直接构建：

```bash
find SubgateRiskRotation -name '*.php' -print0 | xargs -0 -n1 php -l
php tests/run.php
zip -qr ../../dist/subgate-risk-rotation-1.4.0.zip SubgateRiskRotation
(cd ../../dist && shasum -a 256 subgate-risk-rotation-1.4.0.zip > subgate-risk-rotation-1.4.0.zip.sha256)
```

运行配置、恢复状态机与 XBoard 接入说明见 `SubgateRiskRotation/README.md`。
