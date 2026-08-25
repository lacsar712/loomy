from fastapi.testclient import TestClient


def test_boards_list_requires_auth(client: TestClient) -> None:
    response = client.get("/api/boards?workspace_id=00000000-0000-0000-0000-000000000000")
    assert response.status_code == 401


def test_login_rejects_invalid_json(client: TestClient) -> None:
    response = client.post(
        "/api/auth/login",
        content="not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_password_reset_confirm_rejects_weak_password(client: TestClient) -> None:
    """A weak new password must be refused with 400 before the reset token is
    even consumed. Message must not reveal token/user existence."""
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "irrelevant-token", "new_password": "weakpass"},
    )
    assert response.status_code == 400
    detail = response.json()["detail"].lower()
    assert "at least 8 characters" in detail
    assert "invalid or expired" not in detail
