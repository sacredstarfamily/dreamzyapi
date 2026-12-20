import os

basedir = os.path.abspath(os.path.dirname(__file__))


def database_uri():
    url = os.environ.get('DATABASE_URL')
    if url:
        # SQLAlchemy 2 no longer accepts the legacy postgres:// scheme.
        if url.startswith('postgres://'):
            return 'postgresql://' + url[len('postgres://'):]
        return url
    if os.environ.get('RENDER') == 'true':
        raise RuntimeError('DATABASE_URL must be configured on Render')
    return 'sqlite:///' + os.path.join(basedir, 'app.db')


class Config:
    SQLALCHEMY_DATABASE_URI = database_uri()
    SQLALCHEMY_ENGINE_OPTIONS = {'pool_pre_ping': True}
