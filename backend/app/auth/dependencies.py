from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx

from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY


security = HTTPBearer()


def get_authenticated_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials

    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    try:
        response = httpx.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={
                "apikey": SUPABASE_ANON_KEY,
                "Authorization": f"Bearer {token}",
            },
            timeout=10.0,
        )

        if response.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token"
            )

        user = response.json()

        return {
            "user": user,
            "token": token
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication service unavailable"
        )


def get_current_profile(
    auth=Depends(get_authenticated_user)
):
    user = auth["user"]
    token = auth["token"]

    try:
        response = httpx.get(
            f"{SUPABASE_URL}/rest/v1/profiles",
            params={
                "id": f"eq.{user['id']}",
                "select": "id,full_name,role,created_at,updated_at"
            },
            headers={
                "apikey": SUPABASE_ANON_KEY,
                "Authorization": f"Bearer {token}",
            },
            timeout=10.0,
        )

        if response.status_code != 200:
            raise HTTPException(
                status_code=500,
                detail="Unable to retrieve user profile"
            )

        profiles = response.json()

        if not profiles:
            raise HTTPException(
                status_code=404,
                detail="User profile not found"
            )

        return {
            "user": user,
            "token": token,
            "profile": profiles[0]
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve user profile"
        )


def require_viewer(
    current=Depends(get_current_profile)
):
    return current


def require_analyst(
    current=Depends(get_current_profile)
):
    role = current["profile"]["role"]

    if role not in ("analyst", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or administrator privileges required"
        )

    return current


def require_admin(
    current=Depends(get_current_profile)
):
    role = current["profile"]["role"]

    if role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required"
        )

    return current