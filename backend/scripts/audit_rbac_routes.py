import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.routing import APIRoute
from app.main import app


def print_dependency(dep, level=0):
    name = getattr(dep.call, "__name__", str(dep.call))
    print("  " * level + f"- {name}")

    for child in dep.dependencies:
        print_dependency(child, level + 1)


def inspect_router(router, router_name=""):
    print(f"\n{'=' * 70}")
    print(f"ROUTER: {router_name}")
    print(f"{'=' * 70}")

    for route in router.routes:

        if not isinstance(route, APIRoute):
            continue

        methods = sorted(
            method
            for method in route.methods
            if method not in {"HEAD", "OPTIONS"}
        )

        if not methods:
            continue

        print(f"\n{', '.join(methods):8} {route.path}")

        if not route.dependant.dependencies:
            print("         Dependency: NONE")
        else:
            for dependency in route.dependant.dependencies:
                print_dependency(dependency, 1)


print("\n" + "=" * 70)
print("CYBERSHIELD SOC - RBAC ROUTE AUDIT")
print("=" * 70)

router_count = 0

for route in app.routes:

    # FastAPI's included router wrapper
    if hasattr(route, "original_router"):

        original_router = route.original_router

        router_name = getattr(
            original_router,
            "tags",
            None
        )

        if not router_name:
            router_name = f"Router {router_count + 1}"

        inspect_router(
            original_router,
            str(router_name)
        )

        router_count += 1


print("\n" + "=" * 70)
print(f"TOTAL INCLUDED ROUTERS: {router_count}")
print("RBAC ROUTE AUDIT COMPLETE")
print("=" * 70)