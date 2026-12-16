"""User profile management and administrative listing service."""

from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import UserResponse, UserUpdateRequest


class UserService:
    """Business logic for retrieving/updating profiles and listing users."""

    def __init__(self, user_repo: UserRepository) -> None:
        self._user_repo = user_repo

    async def get_profile(self, user: User) -> UserResponse:
        return UserResponse.model_validate(user)

    async def update_profile(
        self,
        user: User,
        payload: UserUpdateRequest,
    ) -> UserResponse:
        updated_user = await self._user_repo.update_name(user, payload.name)
        return UserResponse.model_validate(updated_user)

    async def list_users(self) -> list[UserResponse]:
        users = await self._user_repo.list_all()
        return [UserResponse.model_validate(user) for user in users]
