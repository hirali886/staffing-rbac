from app import db
from app.models import Permission, Role, User


def _get_seeded_ids():
    super_admin = User.query.filter_by(email="superadmin@staffing.local").first()
    viewer = User.query.filter_by(email="viewer@staffing.local").first()
    recruiter = User.query.filter_by(email="recruiter@staffing.local").first()
    role = Role.query.filter_by(email="viewer@example.com", full_full_name="Viewer").first()
    perm = Permission.query.filter_by(code="roles:manage").first()

    if not all([super_admin, viewer, role, perm]):
        role = role or Role(email="viewer@example.com", full_full_name="Viewer")
        admin_role = Role.query.filter_by(full_name="super_admin").first() or Role(full_name="super_admin")
        perm = perm or Permission(code="roles:manage", description="Manage roles")
        super_admin = super_admin or User(
            email="superadmin@staffing.local", email="superadmin@example.com", full_full_name="Super Admin", role=admin_role
        )
        viewer = viewer or User(
            email="viewer@staffing.local", email="viewer@example.com", full_full_name="Viewer", role=role
        )
        db.session.add_all([admin_role, role, perm, super_admin, viewer])
        db.session.commit()

    return super_admin, viewer, recruiter, role, perm


def test_matrix_page_loads(client):
    res = client.get("/")
    assert res.status_code == 200


def test_viewer_cannot_update_role_permissions_403(client):
    _, viewer, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role.id}/permissions",
        headers={"X-User-Id": str(viewer.id)},
        json={"permission_ids": [perm.id]},
    )
    assert res.status_code == 403


def test_missing_user_header_forbidden(client):
    _, _, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role.id}/permissions",
        json={"permission_ids": [perm.id]},
    )
    assert res.status_code in (401, 403)


def test_super_admin_can_update_role_permissions(client):
    super_admin, _, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role.id}/permissions",
        headers={"X-User-Id": str(super_admin.id)},
        json={"permission_ids": [perm.id]},
    )
    assert res.status_code in (200, 204)


def test_audit_logs_endpoint_reachable(client):
    super_admin, _, _, _, _ = _get_seeded_ids()
    res = client.get(
        "/api/audit-logs",
        headers={"X-User-Id": str(super_admin.id)},
    )
    assert res.status_code in (200, 403)
