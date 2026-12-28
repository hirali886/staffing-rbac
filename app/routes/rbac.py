
import click
from flask import Blueprint, request, jsonify, render_template

from app import db
from app.models import (
    User,
    Role,
    Permission,
    UserRole,
    UserPermissionOverride,
    AuditPermissionLog,
)
from app.authz import (
    get_current_actor,
    effective_permissions,
    require_permission,
    can_assign_role,
    log_audit,
)

rbac_bp = Blueprint("rbac", __name__)


@rbac_bp.route("/")
def matrix_page():
    roles = Role.query.order_by(Role.id).all()
    permissions = Permission.query.order_by(
        Permission.resource, Permission.action
    ).all()
    users = User.query.order_by(User.id).all()

    matrix = {
        role.id: {p.id for p in role.permissions}
        for role in roles
    }

    user_roles = UserRole.query.order_by(UserRole.id).all()
    overrides = UserPermissionOverride.query.order_by(
        UserPermissionOverride.id.desc()
    ).all()

    recent_logs = AuditPermissionLog.query.order_by(
        AuditPermissionLog.id.desc()
    ).limit(10).all()

    stats = {
        "users": User.query.count(),
        "roles": Role.query.count(),
        "permissions": Permission.query.count(),
        "audit_logs": AuditPermissionLog.query.count(),
    }

    return render_template(
        "matrix.html",
        roles=roles,
        permissions=permissions,
        users=users,
        matrix=matrix,
        user_roles=user_roles,
        overrides=overrides,
        recent_logs=recent_logs,
        stats=stats,
    )


@rbac_bp.route("/api/permissions/effective/<int:user_id>")
def api_effective_permissions(user_id):
    user = User.query.get_or_404(user_id)

    return jsonify({
        "user_id": user.id,
        "email": user.email,
        "permissions": sorted(effective_permissions(user.id)),
    })


@rbac_bp.route("/api/roles/<int:role_id>/permissions", methods=["PUT"])
@require_permission("roles:manage")
def update_role_permissions(role_id):
    actor = get_current_actor()
    role = Role.query.get_or_404(role_id)

    data = request.get_json(silent=True) or {}
    perm_ids = data.get("permission_ids", [])

    if not isinstance(perm_ids, list):
        return jsonify({"error": "permission_ids must be a list"}), 400

    if any(not isinstance(pid, int) or isinstance(pid, bool) for pid in perm_ids):
        return jsonify({"error": "Invalid permission ID"}), 400

    perms = Permission.query.filter(Permission.id.in_(perm_ids)).all()

    if len(perms) != len(set(perm_ids)):
        return jsonify({"error": "One or more permissions do not exist"}), 400

    if actor.email != "superadmin@staffing.local" and any(
        p.code in ("roles:manage", "payroll:approve") for p in perms
    ):
        return jsonify({"error": "Privilege escalation blocked"}), 403

    old_codes = sorted(p.code for p in role.permissions)
    role.permissions = perms
    new_codes = sorted(p.code for p in perms)

    log_audit(
        actor.id,
        "role",
        role.id,
        "update_permissions",
        {"before": old_codes, "after": new_codes},
    )

    db.session.commit()

    return jsonify({
        "role_id": role.id,
        "permissions": new_codes,
    })


@rbac_bp.route("/api/users/<int:user_id>/roles", methods=["POST"])
@require_permission("roles:manage")
def assign_user_role(user_id):
    actor = get_current_actor()
    target_user = User.query.get_or_404(user_id)

    data = request.get_json(silent=True) or {}
    role_name = data.get("role_name")

    if not isinstance(role_name, str) or not role_name.strip():
        return jsonify({"error": "role_name is required"}), 400

    role = Role.query.filter_by(name=role_name.strip()).first()

    if not role:
        return jsonify({"error": "Role not found"}), 404

    if not can_assign_role(actor.id, role.name):
        return jsonify({"error": "Privilege escalation blocked"}), 403

    existing = UserRole.query.filter_by(
        user_id=target_user.id,
        role_id=role.id,
    ).first()

    if not existing:
        db.session.add(
            UserRole(
                user_id=target_user.id,
                role_id=role.id,
                assigned_by=actor.id,
            )
        )

        log_audit(
            actor.id,
            "user_role",
            f"{target_user.id}:{role.id}",
            "assign",
            {"role": role.name},
        )

        db.session.commit()

    return jsonify({
        "user_id": target_user.id,
        "assigned_role": role.name,
    }), 201


@rbac_bp.route("/api/users/<int:user_id>/overrides", methods=["POST"])
@require_permission("roles:manage")
def set_user_override(user_id):
    actor = get_current_actor()
    target_user = User.query.get_or_404(user_id)

    data = request.get_json(silent=True) or {}
    code = data.get("permission_code")
    effect = data.get("effect")

    if effect not in ("allow", "deny"):
        return jsonify({"error": "effect must be allow or deny"}), 400

    perm = Permission.query.filter_by(code=code).first()

    if not perm:
        return jsonify({"error": "Permission not found"}), 404

    if (
        effect == "allow"
        and code in ("roles:manage", "payroll:approve")
        and actor.email != "superadmin@staffing.local"
    ):
        return jsonify({"error": "Privilege escalation blocked"}), 403

    override = UserPermissionOverride.query.filter_by(
        user_id=target_user.id,
        permission_id=perm.id,
    ).first()

    if override:
        override.effect = effect
    else:
        override = UserPermissionOverride(
            user_id=target_user.id,
            permission_id=perm.id,
            effect=effect,
        )
        db.session.add(override)

    log_audit(
        actor.id,
        "override",
        f"{target_user.id}:{perm.code}",
        "upsert",
        {"effect": effect},
    )

    db.session.commit()

    return jsonify({
        "user_id": target_user.id,
        "permission": perm.code,
        "effect": effect,
    })


@rbac_bp.route("/api/audit-logs")
@require_permission("roles:manage")
def audit_logs():
    logs = AuditPermissionLog.query.order_by(
        AuditPermissionLog.id.desc()
    ).limit(50).all()

    return jsonify([
        {
            "id": log.id,
            "actor_user_id": log.actor_user_id,
            "target_type": log.target_type,
            "target_id": log.target_id,
            "action": log.action,
            "diff": log.diff_json,
            "created_at": log.created_at.isoformat(),
        }
        for log in logs
    ])


@rbac_bp.cli.command("seed")
def seed_data():
    """Seed default staffing roles, permissions, and demo users."""

    perm_defs = [
        ("candidates", "read", "candidates:read", "View candidate profiles"),
        ("candidates", "create", "candidates:create", "Add candidates"),
        ("timesheets", "approve", "timesheets:approve", "Approve worker timesheets"),
        ("payroll", "read", "payroll:read", "View payroll runs"),
        ("payroll", "approve", "payroll:approve", "Approve & disburse payroll"),
        ("roles", "manage", "roles:manage", "Manage roles and permission matrix"),
    ]

    perms = {}

    for res, act, code, desc in perm_defs:
        permission = Permission.query.filter_by(code=code).first()

        if not permission:
            permission = Permission(
                resource=res,
                action=act,
                code=code,
                description=desc,
            )
            db.session.add(permission)

        perms[code] = permission

    role_defs = {
        "super_admin": list(perms.keys()),
        "payroll_admin": [
            "candidates:read",
            "timesheets:approve",
            "payroll:read",
            "payroll:approve",
        ],
        "recruiter_lead": [
            "candidates:read",
            "candidates:create",
            "timesheets:approve",
        ],
        "viewer": ["candidates:read"],
    }

    roles = {}

    for role_name, codes in role_defs.items():
        role = Role.query.filter_by(name=role_name).first()

        if not role:
            role = Role(
                name=role_name,
                description=f"Default {role_name}",
                is_system=True,
            )
            db.session.add(role)

        roles[role_name] = role

    db.session.flush()

    for role_name, codes in role_defs.items():
        roles[role_name].permissions = [perms[code] for code in codes]

    users_defs = [
        ("superadmin@staffing.local", "Super Admin", "super_admin"),
        ("payroll@staffing.local", "Payroll Lead", "payroll_admin"),
        ("recruiter@staffing.local", "Recruiter Lead", "recruiter_lead"),
        ("viewer@staffing.local", "Viewer User", "viewer"),
    ]

    for email, name, role_name in users_defs:
        user = User.query.filter_by(email=email).first()

        if not user:
            user = User(email=email, full_name=name)
            db.session.add(user)
            db.session.flush()

        existing = UserRole.query.filter_by(
            user_id=user.id,
            role_id=roles[role_name].id,
        ).first()

        if not existing:
            db.session.add(
                UserRole(
                    user_id=user.id,
                    role_id=roles[role_name].id,
                )
            )

    db.session.commit()

    click.echo("Seeded RBAC roles, permissions, and demo users.")
