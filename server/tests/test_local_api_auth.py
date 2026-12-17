"""Security tests for local API authentication.
All credentials are synthetic.
No production server or database is used.
"""
import os
import unittest
from unittest.mock import patch
from security import local_api_auth as auth
class LocalAPIAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.token = "a1" * 32
        self.other = "b2" * 32
        self.env_name = auth.TOKEN_ENVIRONMENT_VARIABLE
    def header(self, token=None):
        if token is None:
            token = self.token
        return ["Bearer " + token]
    # ======================================
    # TOKEN VALIDATION - 10 TESTS
    # ======================================
    def test_valid_token(self):
        self.assertTrue(
            auth.is_valid_token(self.token)
        )
    def test_invalid_token_types(self):
        for value in (
            None, True, False, 123,
            b"a" * 64, [], {}, (),
        ):
            with self.subTest(value_type=type(value)):
                self.assertFalse(
                    auth.is_valid_token(value)
                )
    def test_empty_token(self):
        self.assertFalse(
            auth.is_valid_token("")
        )
    def test_short_token(self):
        self.assertFalse(
            auth.is_valid_token("a" * 63)
        )
    def test_long_token(self):
        self.assertFalse(
            auth.is_valid_token("a" * 65)
        )
    def test_uppercase_token(self):
        self.assertFalse(
            auth.is_valid_token("A" * 64)
        )
    def test_non_hexadecimal_token(self):
        self.assertFalse(
            auth.is_valid_token("g" * 64)
        )
    def test_unicode_token(self):
        for value in (
            "\uff41" * 64,
            "\uff11" * 64,
            "\u0661" * 64,
        ):
            self.assertFalse(
                auth.is_valid_token(value)
            )
    def test_token_whitespace(self):
        for value in (
            " " + self.token,
            self.token + " ",
            self.token + "\n",
            self.token + "\t",
            "a" * 63 + " ",
        ):
            self.assertFalse(
                auth.is_valid_token(value)
            )
    def test_token_generation_contract(self):
        with patch.object(
            auth.secrets,
            "token_hex",
            return_value=self.token,
        ) as generator:
            generated = (
                auth.generate_local_api_token()
            )
        generator.assert_called_once_with(32)
        self.assertEqual(
            generated,
            self.token
        )
        self.assertTrue(
            auth.is_valid_token(generated)
        )
    # ======================================
    # CONFIGURATION - 7 TESTS
    # ======================================
    def test_configuration_constants(self):
        self.assertEqual(
            auth.AUTHENTICATION_VERSION, 1
        )
        self.assertEqual(
            auth.TOKEN_BYTES, 32
        )
        self.assertEqual(
            auth.TOKEN_LENGTH, 64
        )
        self.assertEqual(
            self.env_name,
            "JARVIS_LOCAL_API_TOKEN"
        )
    def test_valid_explicit_configuration(self):
        self.assertEqual(
            auth.load_configured_token({
                self.env_name: self.token
            }),
            self.token
        )
    def test_missing_configuration(self):
        with self.assertRaises(
            auth.AuthenticationConfigurationError
        ):
            auth.load_configured_token({})
    def test_empty_configuration(self):
        with self.assertRaises(
            auth.AuthenticationConfigurationError
        ):
            auth.load_configured_token({
                self.env_name: ""
            })
    def test_invalid_configuration(self):
        for value in (
            None,
            123,
            "invalid",
            "A" * 64,
            "a" * 63,
            self.token + "\n",
        ):
            with self.assertRaises(
                auth.AuthenticationConfigurationError
            ):
                auth.load_configured_token({
                    self.env_name: value
                })
    def test_environment_configuration(self):
        with patch.dict(
            os.environ,
            {self.env_name: self.token},
            clear=True,
        ):
            self.assertEqual(
                auth.load_configured_token(),
                self.token
            )
    def test_missing_configuration_never_generates_token(self):
        with patch.object(
            auth.secrets,
            "token_hex",
        ) as generator:
            with self.assertRaises(
                auth.AuthenticationConfigurationError
            ):
                auth.load_configured_token({})
            generator.assert_not_called()
    # ======================================
    # HTTP HEADER VALIDATION - 12 TESTS
    # ======================================
    def test_valid_bearer_header(self):
        self.assertEqual(
            auth.extract_bearer_token(
                self.header()
            ),
            self.token
        )
    def test_case_insensitive_bearer_scheme(self):
        for scheme in (
            "Bearer",
            "bearer",
            "BEARER",
            "bEaReR",
        ):
            self.assertEqual(
                auth.extract_bearer_token([
                    scheme + " " + self.token
                ]),
                self.token
            )
    def test_tuple_header_collection(self):
        self.assertEqual(
            auth.extract_bearer_token(
                tuple(self.header())
            ),
            self.token
        )
    def test_missing_authorization_header(self):
        self.assertIsNone(
            auth.extract_bearer_token([])
        )
    def test_duplicate_identical_headers(self):
        self.assertIsNone(
            auth.extract_bearer_token(
                self.header() + self.header()
            )
        )
    def test_duplicate_conflicting_headers(self):
        self.assertIsNone(
            auth.extract_bearer_token(
                self.header()
                + self.header(self.other)
            )
        )
    def test_invalid_header_collection(self):
        for value in (
            None,
            123,
            self.header()[0],
            {"Authorization": self.header()[0]},
            iter(self.header()),
        ):
            self.assertIsNone(
                auth.extract_bearer_token(value)
            )
    def test_invalid_header_value_types(self):
        for value in (
            None,
            123,
            True,
            b"Bearer " + b"a" * 64,
            [],
            {},
        ):
            self.assertIsNone(
                auth.extract_bearer_token([value])
            )
    def test_unsupported_authentication_scheme(self):
        for scheme in (
            "Basic",
            "Digest",
            "Token",
            "JWT",
        ):
            self.assertIsNone(
                auth.extract_bearer_token([
                    scheme + " " + self.token
                ])
            )
    def test_malformed_header_spacing(self):
        for value in (
            " Bearer " + self.token,
            "Bearer  " + self.token,
            "Bearer\t" + self.token,
            "Bearer" + self.token,
            "Bearer " + self.token + " ",
            "Bearer ",
            "Bearer",
        ):
            self.assertIsNone(
                auth.extract_bearer_token([value])
            )
    def test_header_injection_and_combined_values(self):
        valid = self.header()[0]
        for value in (
            valid + "\r\nX-Test: injected",
            valid + "\n",
            valid + "\x00",
            valid + ", " + valid,
            valid + "\t",
            valid + "\r",
        ):
            self.assertIsNone(
                auth.extract_bearer_token([value])
            )
    def test_header_size_limit(self):
        oversized = (
            "Bearer "
            + "a" * 10000
        )
        self.assertIsNone(
            auth.extract_bearer_token([oversized])
        )
    # ======================================
    # AUTHENTICATION VERIFICATION - 6 TESTS
    # ======================================
    def test_correct_credential(self):
        self.assertTrue(
            auth.verify_bearer_token(
                self.header(),
                self.token
            )
        )
    def test_wrong_credential(self):
        self.assertFalse(
            auth.verify_bearer_token(
                self.header(self.other),
                self.token
            )
        )
    def test_missing_credential(self):
        self.assertFalse(
            auth.verify_bearer_token(
                [],
                self.token
            )
        )
    def test_invalid_configured_credential(self):
        for value in (
            None,
            "",
            "invalid",
            True,
            "A" * 64,
        ):
            self.assertFalse(
                auth.verify_bearer_token(
                    self.header(),
                    value
                )
            )
    def test_constant_time_comparison_used(self):
        original_compare = (
            auth.hmac.compare_digest
        )
        with patch.object(
            auth.hmac,
            "compare_digest",
            wraps=original_compare,
        ) as comparison:
            self.assertTrue(
                auth.verify_bearer_token(
                    self.header(),
                    self.token
                )
            )
            comparison.assert_called_once_with(
                self.token,
                self.token
            )
            comparison.reset_mock()
            self.assertFalse(
                auth.verify_bearer_token(
                    self.header(self.other),
                    self.token
                )
            )
            comparison.assert_called_once_with(
                self.other,
                self.token
            )
    def test_malformed_credentials_skip_comparison(self):
        with patch.object(
            auth.hmac,
            "compare_digest",
        ) as comparison:
            for headers in (
                [],
                ["Basic " + self.token],
                ["Bearer invalid"],
                self.header() + self.header(),
            ):
                self.assertFalse(
                    auth.verify_bearer_token(
                        headers,
                        self.token
                    )
                )
            comparison.assert_not_called()
    # ======================================
    # AUTHENTICATOR CLASS - 5 TESTS
    # ======================================
    def test_authenticator_valid_configuration(self):
        service = auth.LocalAPIAuthenticator(
            self.token
        )
        self.assertTrue(
            service.authenticate(
                self.header()
            )
        )
        self.assertFalse(
            service.authenticate(
                self.header(self.other)
            )
        )
        self.assertFalse(
            service.authenticate([])
        )
    def test_authenticator_invalid_configuration(self):
        for value in (
            None,
            "",
            "invalid",
            "A" * 64,
        ):
            with self.assertRaises(
                auth.AuthenticationConfigurationError
            ):
                auth.LocalAPIAuthenticator(value)
    def test_authenticator_from_environment(self):
        service = (
            auth.LocalAPIAuthenticator
            .from_environment({
                self.env_name: self.token
            })
        )
        self.assertTrue(
            service.authenticate(
                self.header()
            )
        )
        with self.assertRaises(
            auth.AuthenticationConfigurationError
        ):
            auth.LocalAPIAuthenticator.from_environment(
                {}
            )
    def test_authenticator_repr_hides_credential(self):
        service = auth.LocalAPIAuthenticator(
            self.token
        )
        self.assertNotIn(
            self.token,
            repr(service)
        )
        self.assertNotIn(
            self.token,
            str(service)
        )
        self.assertEqual(
            repr(service),
            "LocalAPIAuthenticator(configured=True)"
        )
    def test_authenticator_configuration_snapshot(self):
        environment = {
            self.env_name: self.token
        }
        service = (
            auth.LocalAPIAuthenticator
            .from_environment(environment)
        )
        environment[self.env_name] = self.other
        self.assertTrue(
            service.authenticate(
                self.header()
            )
        )
        self.assertFalse(
            service.authenticate(
                self.header(self.other)
            )
        )
        replacement = (
            auth.LocalAPIAuthenticator
            .from_environment(environment)
        )
        self.assertTrue(
            replacement.authenticate(
                self.header(self.other)
            )
        )
        self.assertFalse(
            replacement.authenticate(
                self.header()
            )
        )
if __name__ == "__main__":
    unittest.main()
