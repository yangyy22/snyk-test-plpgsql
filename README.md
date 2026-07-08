# snyk-test-plpgsql

⚠️ **仅用于 SAST（Snyk）语言覆盖度测试，包含故意植入的漏洞代码，请勿部署到任何真实环境。**

## 语言
PL/pgSQL（PostgreSQL）

## 内容
`vulnerable_user_functions.sql` — 一组 PostgreSQL 函数，包含以下故意植入的漏洞：

1. **SQL 注入**：`get_user_by_name` 中通过字符串拼接 + `EXECUTE`
2. **动态标识符注入**：`get_users_by_column` 未使用 `quote_ident()` / `quote_literal()`
3. **`format()` 误用**：`get_report` 使用 `%s` 而非 `%I`/`%L`，仍可被注入
4. **硬编码凭证 + 可绕过的登录校验**：`admin_login` 中的 `v_backup_pwd`
5. **`SECURITY DEFINER` + 动态SQL 组合的提权风险**：`update_salary_unsafe`

## 备注
GitHub 的语言识别（Linguist）可能将 `.sql` 文件笼统显示为 "SQL"，不影响 Snyk 实际按 PL/pgSQL 语法规则扫描。
