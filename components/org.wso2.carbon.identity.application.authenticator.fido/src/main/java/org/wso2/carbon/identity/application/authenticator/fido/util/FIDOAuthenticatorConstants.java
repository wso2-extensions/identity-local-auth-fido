/*
 * Copyright (c) 2015-2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.application.authenticator.fido.util;

/**
 * Utils class for FIDO Authenticator Constants.
 */
public class FIDOAuthenticatorConstants {
    private FIDOAuthenticatorConstants() {
    }

    public static final String AUTHENTICATOR_NAME = "FIDOAuthenticator";
    public static final String AUTHENTICATOR_FRIENDLY_NAME = "Passkey";
    public static final String UNUSED = "unused";
    public static final String AUTHENTICATION_STATUS = "authentication.failed";
    public static final String AUTHENTICATION_ERROR_MESSAGE = "no.registered.device.found";
    public static final String AUTHENTICATION_FAILED_PROVISIONED_USER_NOT_FOUND_ERROR_MESSAGE =
            "provisioned.user.not.found";
    public static final String AUTHENTICATION_FAILED_ACCOUNT_LOCKED_ERROR_MESSAGE =
            "error.user.account.locked";
    public static final String ERROR_GETTING_ACCOUNT_LOCKED_STATE_MESSAGE =
            "Error occurred while checking account lock status for user: %s";
    public static final String ACCOUNT_LOCKED_ERROR_QUERY_PARAMS =
            "&authFailure=true&authFailureMsg=error.user.account.locked";
    public static final String NO_PASSKEY_ENROLLED_ERROR_QUERY_PARAMS =
            "&authFailure=true&authFailureMsg=no.enrolled.passkey.found";
    public static final String ERROR_REDIRECTING_TO_ERROR_PAGE_MESSAGE =
            "Error occurred while redirecting to error page";

    public static final String U2F_KEY_HANDLE = "KEY_HANDLE";
    public static final String U2F_DEVICE_DATA = "DEVICE_DATA";
    public static final String U2F_DEVICE_METADATA = "TIME_REGISTERED";

    public static final String FIDO_AUTH = "FidoAuth";
    public static final String FIDO2_AUTH = "Fido2Auth";
    public static final String FIDO2_ENROLL = "Fido2Enroll";
    public static final String FIDO2_PASSKEY_STATUS = "Fido2PasskeyStatus";
    public static final String FIDO2_IDENTIFIER_FIRST = "Fido2IdentifierFirst";
    public static final String APP_ID = "AppID";
    public static final String SCRIPT_APP_ID = "appId";

    public static final String URI_LOGIN = "login.do";
    public static final String URI_FIDO_LOGIN = "fido-auth.jsp";
    public static final String URI_FIDO2_ENROLL = "fido2-enroll.jsp";
    public static final String URI_FIDO2_PASSKEY_STATUS = "fido2-passkey-status.jsp";
    public static final String URI_FIDO2_IDENTIFIER_FIRST = "fido2-identifierfirst.jsp";
    public static final String URI_ERROR = "fido2-error.jsp";

    public static final String WEBAUTHN_ENABLED = "FIDO.WebAuthn.Enable";
    public static final String IS_PASSKEY_CREATION_CONSENT_RECEIVED = "isPasskeyCreationConsentReceived";
    public static final String IS_API_BASED_AND_NO_PASSKEY_ENROLLED = "isApiBasedAndNoPasskeyEnrolled";
    public static final String TOKEN_RESPONSE = "tokenResponse";
    public static final String ERROR_CODE = "errorCode";
    public static final String CHALLENGE_RESPONSE = "challengeResponse";
    public static final String SCENARIO = "scenario";
    public static final String USER_NAME = "username";
    public static final String FIDO_KEY_DISPLAY_NAME = "displayName";
    public static final String FIDO_KEY_CREDENTIAL = "credential";
    public static final String FIDO_KEY_ID = "id";
    public static final String IS_IDF_INITIATED_FROM_AUTHENTICATOR = "isIdfInitiatedFromAuthenticator";
    public static final String AUTHENTICATOR_FIDO = "authenticator.Fido";
    public static final String CHALLENGE_DATA = "challengeData";
    public static final String CHALLENGE_DATA_SUFFIX = "_challengeData";

    public static class SQLQueries {
        private SQLQueries() {
        }

        public static final String ADD_DEVICE_REGISTRATION_QUERY = "INSERT INTO FIDO_DEVICE_STORE (TENANT_ID, DOMAIN_NAME," +
                                                                   " USER_NAME, TIME_REGISTERED, KEY_HANDLE, DEVICE_DATA ) VALUES (?, ?, ?, ?, ?, ?)";
        public static final String GET_DEVICE_REGISTRATION_QUERY = "SELECT * FROM FIDO_DEVICE_STORE WHERE TENANT_ID = ? " +
                                                                   "AND DOMAIN_NAME = ? AND USER_NAME = ?";
        public static final String REMOVE_ALL_REGISTRATION_QUERY = "DELETE FROM FIDO_DEVICE_STORE WHERE TENANT_ID = ? " +
                                                               "AND DOMAIN_NAME = ? AND USER_NAME = ?";
        public static final String REMOVE_REGISTRATION_QUERY = "DELETE FROM FIDO_DEVICE_STORE WHERE TENANT_ID = ? " +
                                                                   "AND DOMAIN_NAME = ? AND USER_NAME = ? AND TIME_REGISTERED = ?";
        public static final String UPDATE_USER_DOMAIN_NAME = "UPDATE FIDO_DEVICE_STORE SET DOMAIN_NAME = ?" +
                                                             " WHERE DOMAIN_NAME = ? AND TENANT_ID = ?";

        public static final String DELETE_DEVICE_REGISTRATION_FROM_DOMAIN = "DELETE FROM FIDO_DEVICE_STORE " +
                                                                         "WHERE TENANT_ID = ? AND DOMAIN_NAME = ?";
    }

    /**
     * Constants related to FIDO authentication and registration scenarios.
     */
    public static class ScenarioTypes {
        private ScenarioTypes() {
        }

        public static final String INIT_FIDO_AUTH = "INIT_FIDO_AUTH";
        public static final String CANCEL_FIDO_AUTH = "CANCEL_FIDO_AUTH";
        public static final String INIT_FIDO_ENROLL = "INIT_FIDO_ENROLL";
        public static final String FINISH_FIDO_ENROLL = "FINISH_FIDO_ENROLL";
        public static final String CANCEL_FIDO_ENROLL = "CANCEL_FIDO_ENROLL";
    }

    /**
     * Authenticator config related configurations.
     */
    public static class ConnectorConfig {

        public static final String ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT = "FIDO.EnablePasskeyProgressiveEnrollment";
        public static final String ENABLE_USERNAMELESS_AUTHENTICATION = "FIDO.EnableUsernamelessAuthentication";
        public static final String ENABLE_PASSKEY_RE_ENROLLMENT = "FIDO.EnablePasskeyReEnrollment";
    }

    /**
     * Constants related to log management.
     */
    public static class LogConstants {

        public static final String FIDO_AUTH_SERVICE = "local-auth-fido";

        /**
         * Define action IDs for diagnostic logs.
         */
        public static class ActionIDs {

            public static final String PROCESS_AUTHENTICATION_RESPONSE = "process-fido-authentication-response";
            public static final String VALIDATE_FIDO_REQUEST = "validate-fido-authentication-request";
        }
    }
}
