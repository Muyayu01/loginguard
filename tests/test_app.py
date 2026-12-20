import os, tempfile, unittest, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as module

class LoginGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False)
        self.tmp.close()
        module.DB_PATH = self.tmp.name
        module.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        module.init_db()
        self.client = module.app.test_client()

    def tearDown(self):
        try: os.unlink(self.tmp.name)
        except OSError: pass

    def post(self, path, data):
        self.client.get(path)
        with self.client.session_transaction() as sess:
            token = sess.get("_csrf")
        data["_csrf"] = token
        return self.client.post(path, data=data, follow_redirects=True)

    def test_password_policy_rejects_weak_password(self):
        response = self.post("/register", {"username":"tester", "password":"weak"})
        self.assertIn(b"Password does not meet", response.data)

    def test_register_and_successful_login(self):
        self.post("/register", {"username":"tester", "password":"StrongPass123!"})
        response = self.post("/login", {"username":"tester", "password":"StrongPass123!"})
        self.assertIn(b"Security dashboard", response.data)

    def test_five_failures_trigger_lockout(self):
        self.post("/register", {"username":"tester", "password":"StrongPass123!"})
        for _ in range(5):
            response = self.post("/login", {"username":"tester", "password":"WrongPass123!"})
        self.assertIn(b"temporarily locked", response.data)

if __name__ == "__main__":
    unittest.main()
