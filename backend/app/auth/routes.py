from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, EmailStr

from supabase import create_client

from app.core.supabase import supabase
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.auth.dependencies import (
    get_authenticated_user,
    require_viewer,
    require_analyst,
    require_admin
)

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


class SignupRequest(BaseModel):
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


@router.post("/signup")
def signup(request: SignupRequest):
    try:
        response = supabase.auth.sign_up({
            "email": request.email,
            "password": request.password
        })

        return {
            "message": "Signup successful",
            "user": response.user.model_dump() if response.user else None
        }

    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=str(e)
        )


@router.post("/login")
def login(request: LoginRequest):
    try:
        response = supabase.auth.sign_in_with_password({
            "email": request.email,
            "password": request.password
        })

        return {
            "message": "Login successful",
            "access_token": response.session.access_token if response.session else None,
            "refresh_token": response.session.refresh_token if response.session else None,
            "user": response.user.model_dump() if response.user else None
        }

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )


@router.get("/me")
def get_current_user(auth=Depends(get_authenticated_user)):
    user = auth["user"]
    token = auth["token"]

    try:
        client = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)
        client.postgrest.auth(token)

        user_id = user["id"]

        profile_response = (
            client
            .table("profiles")
            .select("id, full_name, role, created_at, updated_at")
            .eq("id", user_id)
            .single()
            .execute()
        )

        profile = profile_response.data

        if not profile:
            raise HTTPException(
                status_code=404,
                detail="User profile not found"
            )

        return {
            "user_id": user_id,
            "email": user.get("email"),
            "role": profile["role"],
            "profile": profile
        }

    except HTTPException:
        raise

    except Exception as e:
        print("PROFILE ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve user profile"
        )



@router.get("/test/viewer")
def test_viewer_access(current=Depends(require_viewer)):
    return {
        "message": "Viewer access granted",
        "role": current["profile"]["role"]
    }


@router.get("/test/analyst")
def test_analyst_access(current=Depends(require_analyst)):
    return {
        "message": "Analyst access granted",
        "role": current["profile"]["role"]
    }


@router.get("/test/admin")
def test_admin_access(current=Depends(require_admin)):
    return {
        "message": "Admin access granted",
        "role": current["profile"]["role"]
    }
