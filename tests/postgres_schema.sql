CREATE SCHEMA orders;
CREATE SCHEMA billing;

CREATE TABLE public.entries (id bigint PRIMARY KEY, tenant bigint NOT NULL, note text NOT NULL);
CREATE TABLE orders.entries (LIKE public.entries INCLUDING ALL);
CREATE TABLE billing.entries (LIKE public.entries INCLUDING ALL);

INSERT INTO public.entries VALUES (1, 11, 'tenant a'), (2, 22, 'tenant b');
INSERT INTO orders.entries TABLE public.entries;
INSERT INTO billing.entries TABLE public.entries;

ALTER TABLE public.entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.entries FORCE ROW LEVEL SECURITY;
ALTER TABLE orders.entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders.entries FORCE ROW LEVEL SECURITY;
ALTER TABLE billing.entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.entries FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_entries ON public.entries
    USING (tenant = nullif(current_setting('app.tenant_id', true), '')::bigint);
CREATE POLICY tenant_entries ON orders.entries
    USING (tenant = nullif(current_setting('app.tenant_id', true), '')::bigint);
CREATE POLICY tenant_entries ON billing.entries
    USING (tenant = nullif(current_setting('app.tenant_id', true), '')::bigint);

CREATE FUNCTION public.fixture_set_role(use_set_config boolean, target_role text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF use_set_config THEN
        PERFORM set_config('role', target_role, true);
    ELSE
        EXECUTE format('SET LOCAL ROLE %I', target_role);
    END IF;
END;
$$;
