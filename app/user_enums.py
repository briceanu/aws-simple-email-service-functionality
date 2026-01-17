from enum import Enum


class UserEnum(str, Enum):
    admin = 'admin'
    user = 'user'
