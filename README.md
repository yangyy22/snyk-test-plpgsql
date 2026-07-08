# snyk-test-plpgsql

⚠️ **For SAST (Snyk) language-coverage testing only. Contains intentionally planted vulnerabilities. Do NOT deploy anywhere.**

## Language
PL/pgSQL (PostgreSQL)

## Contents
`vulnerable_user_functions.sql` — a set of PostgreSQL functions containing the following intentionally planted vulnerabilities:

1. **SQL Injection**: `get_user_by_name` builds an `EXECUTE` statement via string concatenation
2. **Dynamic identifier injection**: `get_users_by_column` does not use `quote_ident()` / `quote_literal()`
3. **`format()` misuse**: `get_report` uses `%s` instead of `%I`/`%L`, remaining injectable
4. **Hardcoded credential + bypassable login check**: `admin_login`'s `v_backup_pwd`
5. **`SECURITY DEFINER` + dynamic SQL privilege-escalation risk**: `update_salary_unsafe`

## Note
GitHub's language detection (Linguist) may display `.sql` files generically as "SQL" — this does not affect Snyk's ability to scan the file using PL/pgSQL-specific rules.
