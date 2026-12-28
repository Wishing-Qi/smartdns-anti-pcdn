# smartdns-anti-pcdn

自动同步 [xianhongtao/AdGuard-AntiPCDN-Rules](https://github.com/xianhongtao/AdGuard-AntiPCDN-Rules) 并合并本地 `custom-domains.txt`，转为 OpenWrt SmartDNS 可直接加载的 `conf.d` 配置文件（`anti-pcdn.conf`）。

## 固定下载地址

将 `Wishing-Qi/smartdns-anti-pcdn` 替换为你的 GitHub 用户名与仓库名：

- **GitHub Raw**：
  `https://raw.githubusercontent.com/Wishing-Qi/smartdns-anti-pcdn/main/anti-pcdn.conf`
- **jsDelivr CDN（国内直连更稳）**：
  `https://cdn.jsdelivr.net/gh/Wishing-Qi/smartdns-anti-pcdn@main/anti-pcdn.conf`

## OpenWrt SmartDNS 配置步骤

1. 进入 LuCI **服务 → SmartDNS → 域名规则 / 下载文件** 页面。
2. 勾选 **「启用自动更新」**（每日自动拉取）。
3. 在 **「下载文件列表」** 新增一条：
   - **文件名**：`anti-pcdn.conf`
   - **URL**：填入上面的固定下载地址（推荐 jsDelivr 或可直连的 Raw 地址）
   - **类型**：选择 **配置文件**（保存到 `/etc/smartdns/conf.d`）
   - **描述**：`Anti-PCDN`
4. 点击 **「保存并应用」**，再点击 **「更新文件」** 并刷新页面生效。

## 自定义补充域名

直接编辑 [custom-domains.txt](custom-domains.txt)（每行一个域名，支持 `#` 注释）并提交到 `main`，GitHub Actions 会在数秒内自动重新生成 `anti-pcdn.conf`。

## 本地验证

```bash
python3 build_rules.py --self-test
python3 build_rules.py
```
