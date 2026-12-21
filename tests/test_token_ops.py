"""
Unit tests for token exchange and verification logic.

Focused tests that verify error handling branches and core logic
in _exchange_token and _verify_and_decode methods.
"""

import pytest
import time
from unittest.mock import MagicMock, patch

from destinepyauth.authentication import AuthenticationService
from destinepyauth.configs import BaseConfig, BaseExchangeConfig
from destinepyauth.exceptions import AuthenticationError


class TestTokenExchange:
    """Tests for _exchange_token RFC 8693 flow."""

    def test_exchange_fails_when_no_config_provided(self):
        """Test that _exchange_token raises error when exchange_config is None."""
        config = BaseConfig(iam_client="test-client")  # No exchange_config
        auth_service = AuthenticationService(config=config)

        with pytest.raises(AuthenticationError, match="No exchange configuration provided"):
            auth_service._exchange_token("some_token")

    def test_exchange_fails_on_non_200_response(self):
        """Test that non-200 responses raise AuthenticationError with error details."""
        exchange_config = BaseExchangeConfig(
            token_url="https://exchange.example.com/token",
            client_id="client",
            audience="audience",
            subject_issuer="issuer",
        )
        config = BaseConfig(iam_client="test", exchange_config=exchange_config)
        auth_service = AuthenticationService(config=config)

        # Mock a 400 error response with JSON error
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.json.return_value = {"error": "invalid_grant", "error_description": "Token expired"}

        with patch.object(auth_service.session, "post", return_value=mock_response):
            with pytest.raises(AuthenticationError, match="Exchange failed: Token expired"):
                auth_service._exchange_token("expired_token")

    def test_exchange_fails_when_access_token_missing(self):
        """Test that 200 response without access_token raises error."""
        exchange_config = BaseExchangeConfig(
            token_url="https://exchange.example.com/token",
            client_id="client",
            audience="audience",
            subject_issuer="issuer",
        )
        config = BaseConfig(iam_client="test", exchange_config=exchange_config)
        auth_service = AuthenticationService(config=config)

        # Mock 200 response but missing access_token field
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"token_type": "Bearer"}  # No access_token!

        with patch.object(auth_service.session, "post", return_value=mock_response):
            with pytest.raises(AuthenticationError, match="No access token in exchange response"):
                auth_service._exchange_token("original_token")

    def test_exchange_success_returns_access_token(self):
        """Test that successful exchange returns the access_token from response."""
        exchange_config = BaseExchangeConfig(
            token_url="https://exchange.example.com/token",
            client_id="client",
            audience="audience",
            subject_issuer="issuer",
        )
        config = BaseConfig(iam_client="test", exchange_config=exchange_config)
        auth_service = AuthenticationService(config=config)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"access_token": "new_exchanged_token_xyz"}

        with patch.object(auth_service.session, "post", return_value=mock_response):
            result = auth_service._exchange_token("original_token")
            assert result == "new_exchanged_token_xyz"


class TestTokenVerification:
    """Tests for _verify_and_decode JWT verification."""

    ISSUER = "https://auth.destine.eu/realms/desp"

    @staticmethod
    def _service(**kwargs) -> AuthenticationService:
        auth_service = AuthenticationService(config=BaseConfig(iam_client="test", **kwargs))
        auth_service._fetch_jwks = MagicMock(return_value=MagicMock())
        return auth_service

    @staticmethod
    def _decode_returning(claims: dict):
        token_obj = MagicMock()
        token_obj.claims = claims
        return patch("destinepyauth.authentication.joserfc_jwt.decode", return_value=token_obj)

    def _claims(self, **overrides) -> dict:
        now = int(time.time())
        claims = {"sub": "user", "iss": self.ISSUER, "azp": "test", "exp": now + 3600, "iat": now - 10}
        claims.update(overrides)
        return claims

    def test_verify_returns_claims_on_success(self):
        auth_service = self._service()
        claims = self._claims()
        with self._decode_returning(claims) as mock_decode:
            assert auth_service._verify_and_decode("token") == claims
        auth_service._fetch_jwks.assert_called_once_with(self.ISSUER)
        assert mock_decode.call_args.kwargs["algorithms"] == ["RS256"]

    def test_verify_raises_on_signature_failure(self):
        auth_service = self._service()
        with patch(
            "destinepyauth.authentication.joserfc_jwt.decode", side_effect=Exception("Invalid signature")
        ):
            with pytest.raises(AuthenticationError, match="signature verification failed"):
                auth_service._verify_and_decode("token")

    def test_verify_rejects_token_from_other_issuer(self):
        auth_service = self._service()
        with self._decode_returning(self._claims(iss="https://attacker.example/realms/x")):
            with pytest.raises(AuthenticationError, match="issuer"):
                auth_service._verify_and_decode("token")

    def test_verify_rejects_token_for_other_client(self):
        auth_service = self._service()
        with self._decode_returning(self._claims(azp="other-client")):
            with pytest.raises(AuthenticationError, match="authorized party"):
                auth_service._verify_and_decode("token")

    def test_verify_rejects_expired_token(self):
        auth_service = self._service()
        with self._decode_returning(self._claims(exp=int(time.time()) - 3600)):
            with pytest.raises(AuthenticationError, match="expired"):
                auth_service._verify_and_decode("token")

    def test_expected_issuer_uses_exchange_realm(self):
        exchange = BaseExchangeConfig(
            token_url="https://identity.example/auth/realms/dedl/protocol/openid-connect/token",
            client_id="hda-public",
        )
        auth_service = AuthenticationService(config=BaseConfig(iam_client="x", exchange_config=exchange))
        assert auth_service._expected_issuer() == "https://identity.example/auth/realms/dedl"

    def test_expected_issuer_rejects_http(self):
        auth_service = AuthenticationService(config=BaseConfig(iam_client="x", iam_url="http://auth.example"))
        with pytest.raises(AuthenticationError, match="https"):
            auth_service._expected_issuer()

    def test_fetch_jwks_uses_expected_issuer_with_timeout(self):
        auth_service = AuthenticationService(config=BaseConfig(iam_client="x"))
        oidc = MagicMock()
        oidc.json.return_value = {"jwks_uri": "https://auth.destine.eu/certs"}
        jwks = MagicMock()
        jwks.json.return_value = {"keys": []}
        with (
            patch.object(auth_service.session, "get", side_effect=[oidc, jwks]) as mock_get,
            patch("destinepyauth.authentication.KeySet.import_key_set", return_value="keys"),
        ):
            assert auth_service._fetch_jwks(self.ISSUER) == "keys"
        first_call = mock_get.call_args_list[0]
        assert first_call.args[0] == f"{self.ISSUER}/.well-known/openid-configuration"
        assert all(call.kwargs["timeout"] == 10 for call in mock_get.call_args_list)
