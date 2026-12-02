import strawberry
from typing import TYPE_CHECKING, Optional, cast, NewType
from django.conf import settings

from gqlauth.user.types_ import UserType
from gqlauth.core.utils import app_settings
from gqlauth.jwt.types_ import ObtainJSONWebTokenType, RefreshTokenType, TokenType
from gqlauth.models import RefreshToken


from social_django.models import UserSocialAuth

from .utils import dashed_to_camel

if TYPE_CHECKING:
    from gqlauth.core.utils import UserProto


@strawberry.input
class SocialAuthInput:
    provider: str
    access_token: str


SocialJSON = strawberry.scalar(
    NewType("SocialJSON", object),
    serialize=lambda value: dashed_to_camel(value),
    parse_value=lambda value: value
)


def _social_auth_for(user, provider=None):
    """Return the ``UserSocialAuth`` row for ``user``.

    social-auth-app-django renamed the reverse accessor from
    ``social_user`` (``related_name``) to ``social_auth`` in 4.0. Support
    both, and accept a ``UserSocialAuth`` instance directly so callers can
    pass whichever they have.
    """
    if isinstance(user, UserSocialAuth):
        return user
    social = getattr(user, 'social_user', None)  # social-auth-app-django < 4
    if social is not None:
        return social
    manager = getattr(user, 'social_auth', None)  # social-auth-app-django >= 4
    if manager is not None:
        socials = manager.all()
        if provider:
            socials = socials.filter(provider=provider)
        return socials.first()
    return None


def _user_object(user):
    return user.user if isinstance(user, UserSocialAuth) else user


def resolve_extra_data(self, info) -> SocialJSON:
    if self.errors is not None:
        return None
    social = _social_auth_for(self.user, getattr(self, 'provider', None))
    if social is None:
        return None
    social.extra_data.pop('access_token', None)
    return social.extra_data


@strawberry.type
class SocialType(ObtainJSONWebTokenType):
    uid: Optional[str] = strawberry.field(
        description="User's uid", default=None)
    avatar: Optional[str] = strawberry.field(
        description="User's Avarar's URL", default=None)
    provider: Optional[str] = strawberry.field(
        description="OAUTH provider", default=None)
    extra_data: Optional[SocialJSON] = strawberry.field(
        description="Extra data requested from user",
        resolver=resolve_extra_data)

    @classmethod
    def from_social_user(cls, social_user, provider=None) -> "SocialType":
        """
        Creates a new token and possibly a new refresh token based on the user.

        ``social_user`` may be a user instance or a ``UserSocialAuth`` row.
        """
        user = _user_object(social_user)
        social = _social_auth_for(social_user, provider)
        ret = SocialType(
            success=True,
            user=cast(UserType, user),
            token=TokenType.from_user(user),
            uid=social.uid if social is not None else None,
            provider=social.provider if social is not None else None,
        )
        if hasattr(settings, 'SOCIAL_AUTH_PIPELINE') and 'gql_social_auth.pipeline.get_avatar' in settings.SOCIAL_AUTH_PIPELINE:
            ret.avatar = getattr(user, 'avatar', None)
        if app_settings.JWT_LONG_RUNNING_REFRESH_TOKEN:
            ret.refresh_token = cast(RefreshTokenType, RefreshToken.from_user(user))
        return ret
