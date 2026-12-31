-- Roles for the `postgresql` MCP server. Run as an administrator of the target
-- database, after replacing both passwords and the table names:
--   psql -d yourdb -f roles.sql
-- Then set MCP_POSTGRES_READ_DSN and, only if agents may write, MCP_POSTGRES_WRITE_DSN.

CREATE ROLE nexus_mcp_read LOGIN PASSWORD 'change-me' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 10;
ALTER ROLE nexus_mcp_read SET default_transaction_read_only = on;
ALTER ROLE nexus_mcp_read SET statement_timeout = '10s';
GRANT USAGE ON SCHEMA public TO nexus_mcp_read;
-- Name the tables. Granting ALL TABLES would expose whatever is added later.
GRANT SELECT ON public.orders, public.customers TO nexus_mcp_read;

CREATE ROLE nexus_mcp_write LOGIN PASSWORD 'change-me-too' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 5;
ALTER ROLE nexus_mcp_write SET statement_timeout = '10s';
GRANT USAGE ON SCHEMA public TO nexus_mcp_write;
GRANT SELECT, INSERT, UPDATE ON public.orders TO nexus_mcp_write;
