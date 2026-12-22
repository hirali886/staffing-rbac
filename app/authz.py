import json
from functools import wraps
from flask import request, jsonify, g
from app import db
from app.models import User, Role, Permission, UserRole, UserPermissionOverride, AuditPermissionLog

ROLE_RANK = {
    "viewer": 10,
    "recruiter": 20,
    "recruiter_lead": 30,
    "payroll_admin": 40,
    "super_admin": 100,
}


def get_current_actor():
    """Reads actor id from header for local dev/testing (swap for session/JWT in prod)."""
    raw_id = request.headers.get("X-User-Id")
    if not raw_id:
        return None
    try:
        user_id = int(raw_id)
    except ValueError:
        return None
    user = User.query.filter_by(id=user_id, is_active=True).first()
    g.current_user = user
    return user


def effective_permissions(user_id: int) -> set[str]:
    """Computes effective permission codes: role permissions + overrides (deny wins)."""
    rows = (
        db.session.query(Permission.code)
        .join(Role.permissions)
        .join(UserRole, UserRole.role_id == Role.id)
        .filter(UserRole.user_id == user_id)
        .all()
    )
    allowed = {r[0] for r in rows}

    overrides = (
        db.session.query(Permission.code, UserPermissionOverride.effect)
        .join(Permission, Permission.id == UserPermissionOverride.permission_id)
        .filter(UserPermissionOverride.user_id == user_id)
        .all()
    )
    for code, effect in overrides:
        if effect == "allow":
            allowed.add(code)
        elif effect == "deny":
            allowed.discard(code)
    return allowed


def highest_role_rank(user_id: int) -> int:
    roles = (
        db.session.query(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .filter(UserRole.user_id == user_id)
        .all()
    )
    if not roles:
        return 0
    return max(ROLE_RANK.get(r[0], 0) for r in roles)


def require_permission(perm_code: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            actor = get_current_actor()
            if not actor:
                return jsonify({"error": "Authentication required"}), 401
            perms = effective_permissions(actor.id)
            if perm_code not in perms and "admin:all" not in perms:
                return jsonify({"error": "Forbidden", "missing": perm_code}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def can_assign_role(actor_id: int, target_role_name: str) -> bool:
    """Prevents privilege escalation: actor cannot assign a role >= their own rank unless super_admin."""
    actor_rank = highest_role_rank(actor_id)
    target_rank = ROLE_RANK.get(target_role_name, 0)
    if actor_rank >= ROLE_RANK["super_admin"]:
        return True
    return actor_rank > target_rank


def log_audit(actor_id, target_type: str, target_id: str, action: str, diff: dict):
    entry = AuditPermissionLog(
        actor_user_id=actor_id,
        target_type=target_type,
        target_id=str(target_id),
        action=action,
        diff_json=json.dumps(diff),
    )
    db.session.add(entry)