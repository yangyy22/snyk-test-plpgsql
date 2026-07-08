-- =========================================================================
-- vulnerable_user_functions.sql
-- INTENTIONALLY VULNERABLE PL/pgSQL (PostgreSQL) sample for SAST tool
-- testing (Snyk). DO NOT deploy to any real database. For static-analysis
-- testing only.
-- =========================================================================

-- -----------------------------------------------------------------------
-- VULN 1: Classic SQL Injection via string concatenation + EXECUTE.
-- p_username is attacker-controlled and directly concatenated into the
-- query text (no format(), no quote_literal(), no parameters).
-- -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION get_user_by_name(p_username TEXT)
RETURNS SETOF users AS
$func$
DECLARE
    v_sql TEXT;
BEGIN
    v_sql := 'SELECT * FROM users WHERE username = ''' || p_username || '''';
    RETURN QUERY EXECUTE v_sql;
END;
$func$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------
-- VULN 2: Dynamic column/identifier injection. p_column (identifier) and
-- p_value (literal) are both concatenated with no use of
-- quote_ident()/quote_literal() or format('%I', ...).
-- -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION get_users_by_column(p_column TEXT, p_value TEXT)
RETURNS SETOF users AS
$func$
DECLARE
    v_sql TEXT;
BEGIN
    v_sql := 'SELECT * FROM users WHERE ' || p_column || ' = ''' || p_value || '''';
    RETURN QUERY EXECUTE v_sql;
END;
$func$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------
-- VULN 3: format() used unsafely -- %s (plain substitution) instead of
-- %I (identifier) / %L (literal), which still allows injection through
-- the identifier argument.
-- -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION get_report(p_table TEXT, p_filter TEXT)
RETURNS SETOF RECORD AS
$func$
DECLARE
    v_sql TEXT;
    rec   RECORD;
BEGIN
    v_sql := format('SELECT * FROM %s WHERE %s', p_table, p_filter); -- %s, not %I/%L
    FOR rec IN EXECUTE v_sql LOOP
        RETURN NEXT rec;
    END LOOP;
END;
$func$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------
-- VULN 4: Hardcoded credentials embedded in a function, plus a
-- string-built authentication check bypassable via injection
-- (e.g. ' OR '1'='1).
-- -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION admin_login(p_login TEXT, p_password TEXT)
RETURNS BOOLEAN AS
$func$
DECLARE
    v_sql        TEXT;
    v_count      INT;
    v_backup_pwd CONSTANT TEXT := 'Adm1n_Fallback_2024'; -- hardcoded credential
BEGIN
    v_sql := 'SELECT COUNT(*) FROM admin_users WHERE login = ''' || p_login ||
             ''' AND password = ''' || p_password || '''';
    EXECUTE v_sql INTO v_count;

    IF v_count > 0 OR p_password = v_backup_pwd THEN
        RETURN TRUE;
    ELSE
        RETURN FALSE;
    END IF;
END;
$func$ LANGUAGE plpgsql SECURITY DEFINER;

-- -----------------------------------------------------------------------
-- VULN 5: SECURITY DEFINER function combined with dynamic SQL built from
-- caller input -- privilege-escalation-flavored injection, a well-known
-- PostgreSQL anti-pattern (function runs with owner's privileges).
-- -----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION update_salary_unsafe(p_emp_id TEXT, p_new_salary TEXT)
RETURNS VOID AS
$func$
DECLARE
    v_sql TEXT;
BEGIN
    v_sql := 'UPDATE employees SET salary = ' || p_new_salary ||
             ' WHERE employee_id = ' || p_emp_id;
    EXECUTE v_sql;
END;
$func$ LANGUAGE plpgsql SECURITY DEFINER;
