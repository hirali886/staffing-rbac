from app import db
from app.models import Permission, Role, User, UserRole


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

    admin_role = Role.query.filter_by(name="super_admin").first()
    if not admin_role:
        admin_role = Role(name="super_admin", description="Super Admin role", is_system=True)
        db.session.add(admin_role)
        db.session.flush()

    existing_link = UserRole.query.filter_by(user_id=super_admin.id, role_id=admin_role.id).first()
    if not existing_link:
        db.session.add(UserRole(user_id=super_admin.id, role_id=admin_role.id))

    perm = Permission.query.filter_by(code="roles:manage").first()
    if not perm:
        perm = Permission(resource="roles", action="manage", code="roles:manage", description="Manage roles")
        db.session.add(perm)
        db.session.flush()

    if hasattr(admin_role, "permissions") and perm not in admin_role.permissions:
        admin_role.permissions.append(perm)
    db.session.commit()
    return super_admin.id, viewer.id, actor.id, role.id, perm.id if perm else None
def test_matrix_page_loads(client):
    res = client.get("/")
    assert res.status_code == 200


def test_viewer_cannot_update_role_permissions_403(client):
    _, viewer, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role}/permissions",
        headers={"X-User-Id": str(viewer)},
        json={"permission_ids": [perm]},
    )
    assert res.status_code == 403


def test_missing_user_header_forbidden(client):
    _, _, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role}/permissions",
        json={"permission_ids": [perm]},
    )
    assert res.status_code in (401, 403)


def test_super_admin_can_update_role_permissions(client):
    super_admin, _, _, role, perm = _get_seeded_ids()
    res = client.put(
        f"/api/roles/{role}/permissions",
        headers={"X-User-Id": str(super_admin)},
        json={"permission_ids": [perm]},
    )
    assert res.status_code in (200, 204)


def test_audit_logs_endpoint_reachable(client):
    super_admin, _, _, _, _ = _get_seeded_ids()
    res = client.get(
        "/api/audit-logs",
        headers={"X-User-Id": str(super_admin)},
    )
    assert res.status_code in (200, 403)


def test_viewer_cannot_assign_super_admin_role(client):
    from app.models import UserRole

    _, viewer, target, _, perm = _get_seeded_ids()

    viewer_role = Role.query.filter_by(name="viewer").first()
    super_admin_role = Role.query.filter_by(name="super_admin").first()

    if not any(p.id == perm for p in viewer_role.permissions):
        viewer_role.permissions.append(
            Permission.query.get(perm)
        )

    if not UserRole.query.filter_by(
        user_id=viewer, role_id=viewer_role.id
    ).first():
        db.session.add(UserRole(user_id=viewer, role_id=viewer_role.id))

    db.session.commit()

    response = client.post(
        f"/api/users/{target}/roles",
        headers={"X-User-Id": str(viewer)},
        json={"role_name": "super_admin"},
    )

    assert response.status_code == 403

    assigned = UserRole.query.filter_by(
        user_id=target, role_id=super_admin_role.id
    ).first()

    assert assigned is None

