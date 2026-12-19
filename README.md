# Batch Mail Code Tool (邮箱批量登录与取码工具)

轻量级本地桌面工具，零第三方依赖（仅需 Python 3 标准库），每个邮箱独立一横排展示，一键登录收信并自动提取验证码。

## 主要功能
- **独立横排管理**：每行对应一个邮箱账号，支持一键复制邮箱、密码、最新验证码。
- **一键取码 / 批量并发取码**：自动识别中英文验证码及验证链接，支持展开收件箱查看最近邮件。
- **多邮箱支持**：
  - **Outlook / Hotmail**：支持微软 OAuth2（`client_id` + `refresh_token`，自动优先走 Graph API，失败回退 IMAP XOAUTH2）
  - **QQ / Foxmail / 网易 163 / 126 / Gmail / Yahoo / iCloud / 自定义 IMAP**：自动识别 IMAP 服务器与端口，内置网易 IMAP ID 握手兼容。
- **批量导入与导出**：支持 `邮箱----密码`、`邮箱:密码`、`邮箱----密码----client_id----refresh_token` 等常见格式。
- **数据本地存储**：账号数据仅保存在本地 `accounts_data.json`，不经过任何第三方服务器。

## 快速使用
1. 确保本机已安装 Python 3.8+。
2. 双击 `launcher.pyw` 或 `启动工具.bat` 即可无黑框启动独立窗口；或命令行运行：
   ```bash
   python app.py
   ```
   然后浏览器访问 `http://127.0.0.1:18923`。
