import secrets
import string
import hashlib

class Password:
    @staticmethod
    def generate(length=12):
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return ''.join(secrets.choice(alphabet) for _ in range(length))
    
    @staticmethod
    def hash(password, salt=""):
        return hashlib.sha256((password + salt).encode()).hexdigest()
    
    @staticmethod
    def verify(password, hashed, salt=""):
        return Password.hash(password, salt) == hashed
    
    @staticmethod
    def strength(password):
        score = 0
        if len(password) >= 8: score += 1
        if len(password) >= 12: score += 1
        if any(c.isupper() for c in password): score += 1
        if any(c.islower() for c in password): score += 1
        if any(c.isdigit() for c in password): score += 1
        if any(c in string.punctuation for c in password): score += 1
        return score
