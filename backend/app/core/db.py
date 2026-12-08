from pathlib import Path
from sqlalchemy import create_engine, String, Integer, ForeignKey, JSON
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
import os
ROOT=Path(__file__).resolve().parents[2]
engine=create_engine(os.getenv('SENTINEL_DB',f'sqlite:///{ROOT / "sentinel.db"}'),connect_args={'check_same_thread':False})
Session=sessionmaker(engine,expire_on_commit=False)
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__='users'
    id:Mapped[int]=mapped_column(primary_key=True)
    email:Mapped[str]=mapped_column(String(254),unique=True)
    password:Mapped[str]
    role:Mapped[str]=mapped_column(default='analyst')
    settings:Mapped[dict]=mapped_column(JSON,default=dict)
class Record(Base):
    __tablename__='records'
    id:Mapped[int]=mapped_column(primary_key=True)
    owner:Mapped[int]=mapped_column(ForeignKey('users.id'),index=True)
    kind:Mapped[str]=mapped_column(String(32),index=True)
    data:Mapped[dict]=mapped_column(JSON)
    created:Mapped[str]
