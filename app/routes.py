from flask import jsonify, abort, render_template, request

from . import app, db
#from data.tasklist import tasks_list
from .models import User, Dream, Interpretation, Exclusivity, Message, Review
from .auth import basic_auth, token_auth
from sqlalchemy import and_
from sqlalchemy import func, or_, text
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
@app.errorhandler(OperationalError)
def database_unavailable(error):
    db.session.rollback()
    # Do not log connection strings or query parameters.
    app.logger.warning('Database operation unavailable')
    return {'error': 'Dreamzy database is temporarily unavailable. Please try again later.'}, 503


@app.errorhandler(IntegrityError)
def invalid_database_write(error):
    db.session.rollback()
    return {'error': 'The request conflicts with an existing record or references a missing record.'}, 409


def valid_text(value, limit, allow_empty=False):
    return (isinstance(value, str) and '\\x00' not in value
            and len(value) <= limit and (allow_empty or bool(value.strip())))


def valid_dream_fields(data):
    if 'dream' in data and not valid_text(data['dream'], 6000):
        return False
    if 'exclusivity' in data and data['exclusivity'] not in ('PUBLIC', 'EXCLUSIVE', 'PRIVATE'):
        return False
    for field in ('sleepStart', 'sleepEnd', 'sleep_start', 'sleep_end'):
        if field in data and not valid_text(data[field], 128, allow_empty=True):
            return False
    if 'keywords' in data:
        keywords = data['keywords']
        if not isinstance(keywords, list) or len(keywords) > 100:
            return False
        if any(not valid_text(word, 128, allow_empty=True) for word in keywords):
            return False
    return True


@app.route('/')
def index():
    return render_template('index.html')

@app.route('/health')
def health():
    try:
        db.session.execute(text('SELECT 1'))
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.warning('Database readiness check failed')
        return {'status': 'unavailable'}, 503
    return {'status': 'ok'}, 200


@app.route('/users', methods=['POST'])
def create_user():
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    required_fields = ['firstName', 'lastName', 'username', 'email', 'password']
    missing_fields = []
    for field in required_fields:
        if field not in data:
            missing_fields.append(field)
    if missing_fields:
        return {'error': f"{', '.join(missing_fields)} must be in the request body"}, 400
    if any(not valid_text(data[field], 1024 if field == 'password' else 254) for field in required_fields):
        return {'error': 'All registration fields must be nonempty strings'}, 400
    first_name = data.get('firstName')
    last_name = data.get('lastName')
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    check_users = db.session.execute(db.select(User).where( (User.username == username) | (User.email == email) )).scalars().all()
    if check_users:
        return {'error': "A user with that username and/or email already exists"}, 400
    new_user = User(first_name=first_name, last_name=last_name,  username=username, email=email, password=password)

    return new_user.to_dict(), 201

@app.route('/token')
@basic_auth.login_required
def get_token():
    user = basic_auth.current_user()
    return user.get_token()

@app.route('/users/me')
@token_auth.login_required
def get_me():
    user = token_auth.current_user()
    return user.to_dict()

@app.route('/users', methods=['PUT'])
@token_auth.login_required
def update_user():
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    allowed = {'first_name': 254, 'last_name': 254, 'username': 254, 'email': 254, 'password': 1024, 'location': 64}
    if any(field in data and not valid_text(data[field], limit, allow_empty=field == 'location')
           for field, limit in allowed.items()):
        return {'error': 'Invalid profile field'}, 400
    current_user = token_auth.current_user()
    current_user.update(**data)
    return current_user.to_dict()

@app.route('/users', methods=['DELETE'])
@token_auth.login_required
def delete_user():
    current_user = token_auth.current_user()
    current_user.delete()
    return {'success': 'user deleted'}, 204

@app.route('/mydreamz')
@token_auth.login_required
def get_user_dreams():
    current_user = token_auth.current_user()
    dreams = current_user.dreams
    return [dream.to_dict() for dream in dreams]

@app.route('/mydreamz', methods=['POST'])
@token_auth.login_required
def create_dream():
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    required_fields = ['dream', 'sleepStart', 'sleepEnd', 'exclusivity', 'keywords']
    missing_fields = []
    for field in required_fields:
        if field not in data:
            missing_fields.append(field)
    if missing_fields:
        return {'error': f"{', '.join(missing_fields)} must be in the request body"}, 400
    if not valid_dream_fields(data):
        return {'error': 'Invalid dream fields'}, 400
    current_user = token_auth.current_user()
    new_dream = Dream(user_id=current_user.id, dream=data.get('dream'), sleep_start=data.get('sleepStart'), sleep_end=data.get('sleepEnd'), exclusivity=data.get('exclusivity'), keywords=data.get('keywords'))
    return new_dream.to_dict(), 201

@app.route('/mydreamz/<int:dream_id>')
@token_auth.login_required
def get_user_dream(dream_id):
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(
        and_(Dream.id == dream_id, Dream.user_id == current_user.id)
    )).scalar_one_or_none()
    if dream is None:
        return {'error': 'Dream not found'}, 404
    return dream.to_dict()


@app.route('/mydreamz/<int:dream_id>', methods=['PUT'])
@token_auth.login_required
def update_dream(dream_id):
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(Dream.id == dream_id)).scalar_one_or_none()
    if dream is None:
        return {'error': 'Dream not found'}, 404
    if dream.user_id != current_user.id:
        return {'error': 'You are not authorized to update this dream'}, 403
    # The React client submits camelCase sleep fields. Only permit editable
    # content, not ownership, likes, or other server-managed fields.
    aliases = {'sleepStart': 'sleep_start', 'sleepEnd': 'sleep_end'}
    allowed = {'dream', 'sleep_start', 'sleep_end', 'exclusivity', 'keywords'}
    updates = {
        aliases.get(key, key): value for key, value in data.items()
        if aliases.get(key, key) in allowed
    }
    if not valid_dream_fields(updates):
        return {'error': 'Invalid dream fields'}, 400
    dream.update(**updates)
    return dream.to_dict()

@app.route('/mydreamz/<int:dream_id>', methods=['DELETE'])
@token_auth.login_required
def delete_dream(dream_id):
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(Dream.id == dream_id)).scalar_one_or_none()
    if dream is None:
        return {'error': 'Dream not found'}, 404
    if dream.user_id != current_user.id:
        return {'error': 'You are not authorized to delete this dream'}, 403
    dream.delete()
    return {'success': 'dream deleted'}, 204

@app.route('/getdreamz')
@token_auth.login_required
def get_dreams():
    select_stmt = db.select(Dream).where(Dream.exclusivity == Exclusivity.PUBLIC)
    search = request.args.get('search')
    if search:
        select_stmt = select_stmt.where(func.array_to_string(Dream.keywords, ' ').ilike(f'%{search}%'))
    dreams = db.session.execute(select_stmt).scalars().all()
    return [dream.to_dict() for dream in dreams]

@app.route('/getdreamz/<int:dream_id>')
@token_auth.login_required
def get_dream(dream_id):
    dream = db.session.execute(db.select(Dream).where(and_(Dream.id == dream_id, Dream.exclusivity == Exclusivity.PUBLIC))).scalar_one_or_none()
    if dream is None:
        return {'error': 'Dream not found'}, 404
    return dream.to_dict()

@app.route('/getdreamz/<int:dream_id>/sendlike', methods=['POST'])
@token_auth.login_required
def send_like(dream_id):
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(Dream.id == dream_id).with_for_update()).scalar_one_or_none()
    if dream is None or dream.exclusivity != Exclusivity.PUBLIC:
        return {'error': 'Dream not found'}, 404
    # Refresh while locking both rows; concurrent requests cannot overwrite likes.
    db.session.refresh(current_user, with_for_update=True)
    if dream.id in (current_user.liked_dreams or []):
        return dream.to_dict()
    dream.likes = (dream.likes or 0) + 1
    dream.who_liked = (dream.who_liked or []) + [current_user.username]
    current_user.liked_dreams = (current_user.liked_dreams or []) + [dream.id]
    db.session.commit()
    return dream.to_dict()

@app.route('/interpretations', methods=['POST'])
@token_auth.login_required
def create_interpretation():
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    required_fields = ['interpretation', 'dreamId']
    missing_fields = []
    for field in required_fields:
        if field not in data:
            missing_fields.append(field)
    if missing_fields:
        return {'error': f"{', '.join(missing_fields)} must be in the request body"}, 400
    if not valid_text(data['interpretation'], 6000) or type(data['dreamId']) is not int or not 0 < data['dreamId'] < 2**31:
        return {'error': 'Invalid interpretation fields'}, 400
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(Dream.id == data.get('dreamId'))).scalar_one_or_none()
    if dream is None or (
        dream.exclusivity != Exclusivity.PUBLIC and dream.user_id != current_user.id
    ):
        return {'error': 'Dream not found'}, 404
    new_interpretation = Interpretation(interpretation=data.get('interpretation'), dream_id=dream.id, interpreter_id=current_user.id)
    return new_interpretation.to_dict(), 201

@app.route('/interpretations/<int:interpretation_id>', methods=['PUT'])
@token_auth.login_required
def update_interpretation(interpretation_id):
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    current_user = token_auth.current_user()
    interpretation = db.session.execute(db.select(Interpretation).where(Interpretation.id == interpretation_id)).scalar_one_or_none()
    if interpretation is None:
        return {'error': 'Interpretation not found'}, 404
    if interpretation.interpreter_id != current_user.id:
        return {'error': 'You are not authorized to update this interpretation'}, 403
    if not valid_text(data.get('interpretation'), 6000):
        return {'error': 'Interpretation is required and must be at most 6000 characters'}, 400
    interpretation.interpretation = data['interpretation']
    interpretation.save()
    return interpretation.to_dict()

@app.route('/users/messages/<int:user_id>', methods=['POST'])
@token_auth.login_required
def sendMessage(user_id):
    if not request.is_json:
        return {'error': 'Your content-type must be application/json'}, 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    current_user = token_auth.current_user()
    user = db.session.execute(db.select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None:
        return {'error': 'User not found'}, 404
    if current_user.id != user.id:
        return {'error': 'cannot send messages'}, 403
    recipient_id = data.get('messageTo')
    if type(recipient_id) is not int or not 0 < recipient_id < 2**31 or not valid_text(data.get('message'), 6000):
        return {'error': 'Invalid message fields'}, 400
    if db.session.get(User, recipient_id) is None:
        return {'error': 'Recipient not found'}, 404
    new_message = Message(sender_id=current_user.id, receiver_id=recipient_id, message=data['message'])
    return new_message.to_dict(), 201

@app.route('/users/messages/<int:user_id>')
@token_auth.login_required
def getMessages(user_id):
    current_user = token_auth.current_user()
    user = db.session.execute(db.select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None:
        return {'error': 'User not found'}, 404
    if current_user.id != user.id:
        return {'error': 'cannot send messages'}, 403
    messages = db.session.execute(db.select(Message).where(or_(Message.sender_id == current_user.id, Message.receiver_id == current_user.id))).scalars().all()
    return [message.to_dict() for message in messages]

@app.route('/dreams/<int:dream_id>/reviews', methods=['POST'])
@token_auth.login_required
def add_review(dream_id):
    current_user = token_auth.current_user()
    dream = db.session.execute(db.select(Dream).where(Dream.id == dream_id)).scalar_one_or_none()
    if dream is None or (
        dream.exclusivity != Exclusivity.PUBLIC and dream.user_id != current_user.id
    ):
        return {'error': 'Dream not found'}, 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {'error': 'Your content-type must be application/json'}, 400
    if not valid_text(data.get('content'), 1000) or type(data.get('rating')) is not int or not 1 <= data['rating'] <= 5:
        return {'error': 'Review content and a rating from 1 to 5 are required'}, 400
    
    review = Review(
        content=data['content'],
        rating=data['rating'],
        user_id=current_user.id,
        dream_id=dream_id
    )
    return review.to_dict(), 201




