from app import db
from app.models import Permission, Role, User


def _get_seeded_ids():
    super_admin = User.query.filter_by(email="superadmin@staffing.local").first()
    if not super_admin:
        super_admin = User(email="superadmin@staffing.local", full_name="Super Admin")
        db.session.add(super_admin)

    viewer = User.query.filter_by(email="viewer@staffing.local").first()
    if not viewer:
        viewer = User(email="viewer@staffing.local", full_name="Viewer")
        db.session.add(viewer)

    actor = User.query.filter_by(email="actor@staffing.local").first()
    if not actor:
        actor = User(email="actor@staffing.local", full_name="Actor")
        db.session.add(actor)

    role = Role.query.filter_by(name="viewer").first()
    if not role:
        role = Role(name="viewer", description="Viewer role")
        db.session.add(role)

    perm = Permission.query.first()
    db.session.commit()
    return super_admin.id, viewer.id, actor.id, role.id, perm.id if perm else None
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
