import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from flask import Blueprint, request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash
import jwt

from backend.database import get_user_by_email, create_user, update_user_profile, get_user_by_id
from backend.utils.security import generate_jwt_token, decode_jwt_token, revoke_token
from backend.app import app

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

logger = logging.getLogger(__name__)


class AuthService:
    _instance = None

    @staticmethod
    def get_instance():
        if AuthService._instance is None:
            AuthService._instance = AuthService()
        return AuthService._instance

    def __init__(self):
        self.jwt_secret = current_app.config.get('JWT_SECRET_KEY', 'supersecretkey')
        self.jwt_algorithm = current_app.config.get('JWT_ALGORITHM', 'HS256')
        self.jwt_exp_delta = current_app.config.get('JWT_EXPIRATION_DELTA', timedelta(hours=1))

    def register_user(self, email: str, password: str, full_name: Optional[str] = None) -> Dict[str, Any]:
        logger.debug(f"Attempting to register user with email: {email}")
        if get_user_by_email(email):
            logger.warning(f"Registration failed: Email {email} already exists")
            raise ValueError("Email already registered")

        hashed_password = generate_password_hash(password)
        user_data = {
            'email': email,
            'password_hash': hashed_password,
            'full_name': full_name,
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow(),
        }
        user = create_user(user_data)
        logger.info(f"User registered successfully: {email}")
        return user

    def authenticate_user(self, email: str, password: str) -> Optional[Dict[str, Any]]:
        logger.debug(f"Authenticating user with email: {email}")
        user = get_user_by_email(email)
        if not user:
            logger.warning(f"Authentication failed: User {email} not found")
            return None
        if not check_password_hash(user['password_hash'], password):
            logger.warning(f"Authentication failed: Incorrect password for user {email}")
            return None
        logger.info(f"User authenticated successfully: {email}")
        return user

    def generate_token(self, user_id: int) -> str:
        payload = {
            'user_id': user_id,
            'exp': datetime.utcnow() + self.jwt_exp_delta,
            'iat': datetime.utcnow()
        }
        token = jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
        logger.debug(f"Generated JWT token for user_id: {user_id}")
        return token

    def decode_token(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=[self.jwt_algorithm])
            logger.debug(f"Decoded JWT token successfully for user_id: {payload.get('user_id')}")
            return payload
        except jwt.ExpiredSignatureError:
            logger.warning("JWT token expired")
            return None
        except jwt.InvalidTokenError:
            logger.warning("Invalid JWT token")
            return None

    def logout(self, token: str) -> None:
        revoke_token(token)
        logger.info("User logged out and token revoked")

    def update_profile(self, user_id: int, profile_data: Dict[str, Any]) -> Dict[str, Any]:
        logger.debug(f"Updating profile for user_id: {user_id}")
        user = get_user_by_id(user_id)
        if not user:
            logger.error(f"User not found for profile update: user_id {user_id}")
            raise ValueError("User not found")

        allowed_fields = {'full_name', 'phone_number', 'profile_picture_url'}
        update_fields = {k: v for k, v in profile_data.items() if k in allowed_fields}
        if not update_fields:
            logger.warning("No valid profile fields provided for update")
            raise ValueError("No valid profile fields to update")

        update_fields['updated_at'] = datetime.utcnow()
        updated_user = update_user_profile(user_id, update_fields)
        logger.info(f"Profile updated successfully for user_id: {user_id}")
        return updated_user


auth_service = AuthService.get_instance()


@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Invalid input'}), 400

    email = data.get('email')
    password = data.get('password')
    full_name = data.get('full_name')

    if not email or not password:
        return jsonify({'error': 'Email and password are required'}), 400

    try:
        user = auth_service.register_user(email=email, password=password, full_name=full_name)
        return jsonify({'message': 'User registered successfully', 'user_id': user['id']}), 201
    except ValueError as e:
        return jsonify({'error': str(e)}), 409
    except Exception as e:
        logger.exception("Unexpected error during registration")
        return jsonify({'error': 'Internal server error'}), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Invalid input'}), 400

    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({'error': 'Email and password are required'}), 400

    user = auth_service.authenticate_user(email=email, password=password)
    if not user:
        return jsonify({'error': 'Invalid email or password'}), 401

    token = auth_service.generate_token(user_id=user['id'])
    return jsonify({'token': token, 'user': {'id': user['id'], 'email': user['email'], 'full_name': user.get('full_name')}}), 200


@auth_bp.route('/logout', methods=['POST'])
def logout():
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'Authorization token required'}), 401

    token = auth_header.split(' ')[1]
    auth_service.logout(token)
    return jsonify({'message': 'Logged out successfully'}), 200


@auth_bp.route('/profile', methods=['GET', 'PUT'])
def profile():
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'Authorization token required'}), 401

    token = auth_header.split(' ')[1]
    payload = auth_service.decode_token(token)
    if not payload:
        return jsonify({'error': 'Invalid or expired token'}), 401

    user_id = payload.get('user_id')
    if request.method == 'GET':
        user = get_user_by_id(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        user_profile = {
            'id': user['id'],
            'email': user['email'],
            'full_name': user.get('full_name'),
            'phone_number': user.get('phone_number'),
            'profile_picture_url': user.get('profile_picture_url'),
            'created_at': user.get('created_at').isoformat() if user.get('created_at') else None,
            'updated_at': user.get('updated_at').isoformat() if user.get('updated_at') else None,
        }
        return jsonify(user_profile), 200

    if request.method == 'PUT':
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Invalid input'}), 400
        try:
            updated_user = auth_service.update_profile(user_id, data)
            return jsonify({'message': 'Profile updated successfully', 'user': updated_user}), 200
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        except Exception:
            logger.exception("Unexpected error during profile update")
            return jsonify({'error': 'Internal server error'}), 500


# Register blueprint with the Flask app
app.register_blueprint(auth_bp)