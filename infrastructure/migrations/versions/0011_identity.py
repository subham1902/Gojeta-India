"""identity: users, memberships, operator access grants (M8)

- users is global (no organisation_id). RLS: a user row is visible to the app role when it is
  the session's own user (`app.user_id`) or a member of the current organisation. The app role
  can only SELECT; rows are written by SECURITY DEFINER functions.
- memberships and operator_access_grants are tenant tables (ENABLE/FORCE RLS).
- New IDs-only lookups (need owner acceptance, like the earlier ones; G-ADR-029):
  auth_find_user, auth_claim_user, auth_user_memberships, auth_operator_grants,
  auth_is_operator, invite_user.

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"
_USER_CTX = "current_setting('app.user_id', true)"
ROLES = "'org_admin','lead_assessor','assessor','approver','viewer','operator'"
_FUNCS = (
    "auth_find_user(text, text)",
    "auth_claim_user(text, text, text, text, boolean)",
    "auth_user_memberships(text)",
    "auth_operator_grants(text)",
    "auth_is_operator(text)",
    "invite_user(text, text, text)",
)


def _ts(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True), nullable=True)
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _org() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False)


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("email", sa.Text, nullable=False),
        sa.Column("display_name", sa.Text, nullable=False, server_default=""),
        sa.Column("idp_issuer", sa.Text, nullable=True),
        sa.Column("idp_subject", sa.Text, nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
        _ts("created_at"),
        _ts("last_login_at", nullable=True),
        sa.UniqueConstraint("idp_issuer", "idp_subject", name="users_idp_key"),
        sa.CheckConstraint("status IN ('active','disabled')", name="users_status_check"),
        sa.CheckConstraint(
            "(idp_issuer IS NULL) = (idp_subject IS NULL)", name="users_idp_pair_check"
        ),
    )
    op.execute("CREATE UNIQUE INDEX users_email_key ON users (lower(email))")

    op.create_table(
        "memberships",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("user_id", sa.Text, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", sa.Text, nullable=False),
        sa.Column("created_by", sa.Text, nullable=False),
        _ts("created_at"),
        sa.UniqueConstraint("organisation_id", "user_id", name="memberships_org_user_key"),
        sa.UniqueConstraint("organisation_id", "id", name="memberships_org_id_key"),
        sa.CheckConstraint(f"role IN ({ROLES})", name="memberships_role_check"),
    )
    op.create_index("memberships_organisation_id_idx", "memberships", ["organisation_id"])
    op.create_index("memberships_user_idx", "memberships", ["user_id"])

    op.create_table(
        "operator_access_grants",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("operator_user_id", sa.Text, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("granted_by", sa.Text, nullable=False),
        sa.Column(
            "auto_granted_by_contract", sa.Boolean, nullable=False, server_default=sa.false()
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ts("revoked_at", nullable=True),
        _ts("created_at"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '30 days'",
            name="operator_access_grants_expiry_check",
        ),
        sa.CheckConstraint("length(reason) BETWEEN 3 AND 1000", name="operator_grants_reason"),
    )
    op.create_index(
        "operator_access_grants_lookup_idx",
        "operator_access_grants",
        ["organisation_id", "operator_user_id"],
    )

    for table in ("memberships", "operator_access_grants"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )
    op.execute("REVOKE DELETE ON operator_access_grants FROM gojeta_app")
    op.execute("REVOKE UPDATE ON operator_access_grants FROM gojeta_app")
    op.execute("GRANT UPDATE (revoked_at) ON operator_access_grants TO gojeta_app")

    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY user_visibility ON users FOR SELECT USING ("
        f" id = {_USER_CTX} OR EXISTS (SELECT 1 FROM memberships m"
        f"  WHERE m.user_id = users.id AND m.organisation_id = {_ORG_CTX}))"
    )
    op.execute("REVOKE INSERT, UPDATE, DELETE ON users FROM gojeta_app")
    op.execute("CREATE POLICY owner_all ON users FOR ALL TO gojeta_owner USING (true)")
    op.execute("CREATE POLICY auth_lookup ON memberships FOR SELECT TO gojeta_owner USING (true)")
    op.execute(
        "CREATE POLICY auth_lookup ON operator_access_grants FOR SELECT TO gojeta_owner"
        " USING (true)"
    )
    # The login lookups return organisation names and kinds for the user's own memberships.
    op.execute(
        "CREATE POLICY identity_lookup ON organisations FOR SELECT TO gojeta_owner USING (true)"
    )

    # ---------------------------------------------------------------- IDs-only lookups
    op.execute(
        """
        CREATE FUNCTION auth_find_user(p_issuer text, p_subject text)
        RETURNS TABLE (user_id text, status text)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            UPDATE public.users SET last_login_at = now()
            WHERE idp_issuer = p_issuer AND idp_subject = p_subject
            RETURNING id, status
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION auth_claim_user(p_issuer text, p_subject text, p_email text,
                                        p_name text, p_email_verified boolean)
        RETURNS TABLE (user_id text, status text)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            -- First login of an invited user: bind the IdP identity to the invitation by
            -- verified email, once. Returns nothing if there is no unclaimed invitation.
            UPDATE public.users SET idp_issuer = p_issuer, idp_subject = p_subject,
                   display_name = CASE WHEN display_name = '' THEN left(p_name, 200)
                                       ELSE display_name END,
                   last_login_at = now()
            WHERE p_email_verified AND lower(email) = lower(p_email) AND idp_subject IS NULL
            RETURNING id, status
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION auth_user_memberships(p_user_id text)
        RETURNS TABLE (organisation_id text, role text, org_kind text, org_name text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT m.organisation_id, m.role, o.kind, o.name FROM public.memberships m
            JOIN public.organisations o ON o.id = m.organisation_id
            JOIN public.users u ON u.id = m.user_id
            WHERE m.user_id = p_user_id AND u.status = 'active'
            ORDER BY o.name, m.organisation_id
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION auth_operator_grants(p_user_id text)
        RETURNS TABLE (organisation_id text, org_name text, expires_at timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT g.organisation_id, o.name, max(g.expires_at)
            FROM public.operator_access_grants g
            JOIN public.organisations o ON o.id = g.organisation_id
            WHERE g.operator_user_id = p_user_id AND g.revoked_at IS NULL
              AND g.expires_at > now()
            GROUP BY g.organisation_id, o.name ORDER BY o.name
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION auth_is_operator(p_user_id text) RETURNS boolean
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT EXISTS (
                SELECT 1 FROM public.memberships m
                JOIN public.organisations o ON o.id = m.organisation_id
                JOIN public.users u ON u.id = m.user_id
                WHERE m.user_id = p_user_id AND m.role = 'operator' AND o.kind = 'gojeta'
                  AND u.status = 'active')
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION invite_user(p_new_id text, p_email text, p_name text) RETURNS text
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE uid text;
        BEGIN
            SELECT id INTO uid FROM public.users WHERE lower(email) = lower(p_email);
            IF uid IS NULL THEN
                uid := p_new_id;
                INSERT INTO public.users (id, email, display_name)
                VALUES (uid, lower(p_email), left(coalesce(p_name, ''), 200));
            END IF;
            RETURN uid;
        END;
        $$
        """
    )
    for fn in _FUNCS:
        op.execute(f"ALTER FUNCTION {fn} OWNER TO gojeta_owner")
        op.execute(f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {fn} TO gojeta_app")


def downgrade() -> None:
    for fn in _FUNCS:
        op.execute(f"DROP FUNCTION IF EXISTS {fn}")
    op.execute("DROP POLICY IF EXISTS user_visibility ON users")
    op.execute("DROP POLICY IF EXISTS identity_lookup ON organisations")
    for table in ("operator_access_grants", "memberships", "users"):
        op.drop_table(table)
