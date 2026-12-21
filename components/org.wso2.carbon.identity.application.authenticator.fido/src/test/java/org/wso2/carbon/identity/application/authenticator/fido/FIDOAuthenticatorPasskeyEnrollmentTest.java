/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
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

package org.wso2.carbon.identity.application.authenticator.fido;

import com.fasterxml.jackson.core.JsonProcessingException;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.extension.identity.helper.FederatedAuthenticatorUtil;
import org.wso2.carbon.identity.application.authentication.framework.AuthenticatorFlowStatus;
import org.wso2.carbon.identity.application.authentication.framework.config.ConfigurationFacade;
import org.wso2.carbon.identity.application.authentication.framework.config.builder.FileBasedConfigurationBuilder;
import org.wso2.carbon.identity.application.authentication.framework.config.model.AuthenticatorConfig;
import org.wso2.carbon.identity.application.authentication.framework.config.model.SequenceConfig;
import org.wso2.carbon.identity.application.authentication.framework.config.model.StepConfig;
import org.wso2.carbon.identity.application.authentication.framework.context.AuthenticationContext;
import org.wso2.carbon.identity.application.authentication.framework.exception.AuthenticationFailedException;
import org.wso2.carbon.identity.application.authentication.framework.exception.InvalidCredentialsException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.authenticator.fido.connector.FIDOAuthenticatorConfigImpl;
import org.wso2.carbon.identity.application.authenticator.fido.exception.FIDOAuthenticatorServerException;
import org.wso2.carbon.identity.application.authenticator.fido.internal.FIDOAuthenticatorServiceDataHolder;
import org.wso2.carbon.identity.application.authenticator.fido.util.FIDOAuthenticatorConstants;
import org.wso2.carbon.identity.application.authenticator.fido.util.FIDOAuthenticatorConstants.ConnectorConfig;
import org.wso2.carbon.identity.application.authenticator.fido.util.FIDOAuthenticatorConstants.ScenarioTypes;
import org.wso2.carbon.identity.application.authenticator.fido.util.FIDOUtil;
import org.wso2.carbon.identity.application.authenticator.fido2.core.WebAuthnService;
import org.wso2.carbon.identity.application.authenticator.fido2.dto.FIDO2RegistrationRequest;
import org.wso2.carbon.identity.application.authenticator.fido2.exception.FIDO2AuthenticatorClientException;
import org.wso2.carbon.identity.application.authenticator.fido2.exception.FIDO2AuthenticatorServerException;
import org.wso2.carbon.identity.application.authenticator.fido2.util.Either;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.JustInTimeProvisioningConfig;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.core.ServiceURL;
import org.wso2.carbon.identity.core.ServiceURLBuilder;
import org.wso2.carbon.identity.core.URLBuilderException;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.idp.mgt.IdpManager;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import static org.mockito.AdditionalMatchers.and;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests passkey progressive enrollment and passkey re-enrollment in {@link FIDOAuthenticator}.
 * <p>
 * Groups (see each test's description):
 * A - settings and consent flag, B - first-time enrollment (no passkeys), C - re-enrollment (passkeys exist),
 * D - enrollment scenario switch, E - WebAuthn start and finish errors, F - page and redirect errors,
 * G - federated users, H - no user resolved yet, I - the re-enrollment connector setting.
 */
public class FIDOAuthenticatorPasskeyEnrollmentTest {

    private static final String USERNAME = "john";
    private static final String USER_STORE_DOMAIN = "PRIMARY";
    private static final String JIT_USER_STORE_DOMAIN = "JITSTORE";
    private static final String SUPER_TENANT_DOMAIN = "carbon.super";
    private static final String APP_NAME = "PasskeyApp";
    private static final String ENDPOINT_BASE = "https://localhost:9443/authenticationendpoint/";
    private static final String LOGIN_PAGE_URL = ENDPOINT_BASE + FIDOAuthenticatorConstants.URI_LOGIN;
    private static final String ENROLL_PAGE_URL = ENDPOINT_BASE + FIDOAuthenticatorConstants.URI_FIDO2_ENROLL;
    private static final String STATUS_PAGE_URL = ENDPOINT_BASE + FIDOAuthenticatorConstants.URI_FIDO2_PASSKEY_STATUS;
    private static final String SIGN_IN_PAGE_URL = ENDPOINT_BASE + "fido2-auth.jsp";
    private static final String ERROR_PAGE_URL = ENDPOINT_BASE + "fido2-error.jsp";
    private static final String CREDENTIAL_ID = "credential-id";
    private static final String DISPLAY_NAME = "My laptop";
    private static final String CHALLENGE_RESPONSE =
            "{\"requestId\":\"request-id\",\"credential\":{\"id\":\"" + CREDENTIAL_ID + "\"}}";
    private static final String ERROR_CHALLENGE_RESPONSE =
            "{\"requestId\":\"request-id\",\"" + FIDOAuthenticatorConstants.ERROR_CODE + "\":\"NotAllowedError\"}";
    private static final String START_ENROLLMENT_DATA = "{\"publicKeyCredentialCreationOptions\":{}}";
    private static final String START_SIGN_IN_DATA = "{\"publicKeyCredentialRequestOptions\":{}}";
    private static final String AUTHENTICATOR_MESSAGE = "authenticatorMessage";

    private FIDOAuthenticator fidoAuthenticator;
    private Map<String, String> authenticatorParameters;

    // What the WebAuthnService instances created by the authenticator do; set per test before calling process.
    private boolean userHasPasskeys;
    private Either<String, FIDO2RegistrationRequest> startEnrollmentResult;
    private Exception startEnrollmentError;
    private Exception finishEnrollmentError;
    private Exception displayNameError;

    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private FileBasedConfigurationBuilder fileBasedConfigurationBuilder;
    @Mock
    private FIDOAuthenticatorServiceDataHolder serviceDataHolder;
    @Mock
    private ConfigurationFacade configurationFacade;
    @Mock
    private IdpManager idpManager;

    private MockedStatic<IdentityUtil> identityUtilMock;
    private MockedStatic<IdentityTenantUtil> identityTenantUtilMock;
    private MockedStatic<LoggerUtils> loggerUtilsMock;
    private MockedStatic<FIDOAuthenticatorServiceDataHolder> serviceDataHolderMock;
    private MockedStatic<FileBasedConfigurationBuilder> fileBasedConfigurationBuilderMock;
    private MockedStatic<FIDOUtil> fidoUtilMock;
    private MockedStatic<org.wso2.carbon.identity.application.authenticator.fido2.util.FIDOUtil> fido2UtilMock;
    private MockedStatic<FrameworkUtils> frameworkUtilsMock;
    private MockedStatic<ConfigurationFacade> configurationFacadeMock;
    private MockedStatic<ServiceURLBuilder> serviceURLBuilderMock;
    private MockedStatic<FederatedAuthenticatorUtil> federatedAuthenticatorUtilMock;
    private MockedConstruction<WebAuthnService> webAuthnServices;

    @BeforeMethod
    public void setUp() throws Exception {

        fidoAuthenticator = FIDOAuthenticator.getInstance();
        MockitoAnnotations.openMocks(this);

        userHasPasskeys = false;
        startEnrollmentResult = Either.right(mock(FIDO2RegistrationRequest.class));
        startEnrollmentError = null;
        finishEnrollmentError = null;
        displayNameError = null;

        identityUtilMock = Mockito.mockStatic(IdentityUtil.class);
        identityUtilMock.when(IdentityUtil::getPrimaryDomainName).thenReturn(USER_STORE_DOMAIN);
        identityUtilMock.when(() -> IdentityUtil.getProperty(FIDOAuthenticatorConstants.WEBAUTHN_ENABLED))
                .thenReturn("true");
        identityTenantUtilMock = Mockito.mockStatic(IdentityTenantUtil.class);
        loggerUtilsMock = Mockito.mockStatic(LoggerUtils.class);
        loggerUtilsMock.when(LoggerUtils::isDiagnosticLogsEnabled).thenReturn(true);
        serviceDataHolderMock = Mockito.mockStatic(FIDOAuthenticatorServiceDataHolder.class);
        serviceDataHolderMock.when(FIDOAuthenticatorServiceDataHolder::getInstance).thenReturn(serviceDataHolder);
        serviceDataHolderMock.when(FIDOAuthenticatorServiceDataHolder::getIdpManager).thenReturn(idpManager);

        authenticatorParameters = new HashMap<>();
        authenticatorParameters.put(FIDOAuthenticatorConstants.APP_ID, "https://localhost:9443");
        authenticatorParameters.put(FIDOAuthenticatorConstants.FIDO2_PASSKEY_STATUS, STATUS_PAGE_URL);
        authenticatorParameters.put(FIDOAuthenticatorConstants.FIDO2_ENROLL, ENROLL_PAGE_URL);
        authenticatorParameters.put(FIDOAuthenticatorConstants.FIDO2_AUTH, SIGN_IN_PAGE_URL);
        AuthenticatorConfig authenticatorConfig = new AuthenticatorConfig();
        authenticatorConfig.setParameterMap(authenticatorParameters);
        fileBasedConfigurationBuilderMock = Mockito.mockStatic(FileBasedConfigurationBuilder.class);
        fileBasedConfigurationBuilderMock.when(FileBasedConfigurationBuilder::getInstance)
                .thenReturn(fileBasedConfigurationBuilder);
        when(fileBasedConfigurationBuilder.getAuthenticatorBean(anyString())).thenReturn(authenticatorConfig);

        fidoUtilMock = Mockito.mockStatic(FIDOUtil.class);
        fidoUtilMock.when(FIDOUtil::getErrorPageUrl).thenReturn(ERROR_PAGE_URL);
        mockPasskeyConfigs(true, true);

        fido2UtilMock = Mockito.mockStatic(
                org.wso2.carbon.identity.application.authenticator.fido2.util.FIDOUtil.class);
        fido2UtilMock.when(() -> org.wso2.carbon.identity.application.authenticator.fido2.util.FIDOUtil
                .writeJson(any())).thenReturn(START_ENROLLMENT_DATA);

        // Only the check that needs a configured login flow is stubbed; the rest of FrameworkUtils is real.
        frameworkUtilsMock = Mockito.mockStatic(FrameworkUtils.class, Mockito.CALLS_REAL_METHODS);
        frameworkUtilsMock.when(() -> FrameworkUtils.isPreviousIdPAuthenticationFlowHandler(any())).thenReturn(false);

        configurationFacadeMock = Mockito.mockStatic(ConfigurationFacade.class);
        configurationFacadeMock.when(ConfigurationFacade::getInstance).thenReturn(configurationFacade);
        when(configurationFacade.getAuthenticationEndpointURL()).thenReturn(LOGIN_PAGE_URL);

        serviceURLBuilderMock = Mockito.mockStatic(ServiceURLBuilder.class);
        federatedAuthenticatorUtilMock = Mockito.mockStatic(FederatedAuthenticatorUtil.class);

        webAuthnServices = Mockito.mockConstruction(WebAuthnService.class, (service, ctx) -> {
            when(service.isFidoKeyRegistered(any(AuthenticatedUser.class))).thenAnswer(i -> userHasPasskeys);
            if (startEnrollmentError != null) {
                when(service.startFIDO2UsernamelessRegistration(anyString(), anyString()))
                        .thenThrow(startEnrollmentError);
            } else {
                when(service.startFIDO2UsernamelessRegistration(anyString(), anyString()))
                        .thenReturn(startEnrollmentResult);
            }
            if (finishEnrollmentError != null) {
                doThrow(finishEnrollmentError).when(service).finishFIDO2Registration(anyString(), anyString());
            }
            if (displayNameError != null) {
                doThrow(displayNameError).when(service)
                        .updateFIDO2DeviceDisplayName(anyString(), anyString(), anyString());
            }
            when(service.startAuthentication(anyString(), anyString(), anyString(), anyString()))
                    .thenReturn(START_SIGN_IN_DATA);
            when(service.startUsernamelessAuthentication(anyString())).thenReturn(START_SIGN_IN_DATA);
        });
    }

    @AfterMethod
    public void tearDown() {

        webAuthnServices.close();
        identityUtilMock.close();
        identityTenantUtilMock.close();
        loggerUtilsMock.close();
        serviceDataHolderMock.close();
        fileBasedConfigurationBuilderMock.close();
        fidoUtilMock.close();
        fido2UtilMock.close();
        frameworkUtilsMock.close();
        configurationFacadeMock.close();
        serviceURLBuilderMock.close();
        federatedAuthenticatorUtilMock.close();
    }

    /**
     * Runs a scenario test once for a first-time enrollment (no passkeys) and once for a re-enrollment (passkeys
     * exist, re-enrollment on). Both reach the same enrollment scenario handling.
     */
    @DataProvider(name = "enrollmentKinds")
    public Object[][] enrollmentKinds() {

        return new Object[][]{{false}, {true}};
    }

    // ---------------------------------------------------------------- A. Settings and consent flag

    @Test(description = "A1: the progressive enrollment setting is passed to the login pages as an endpoint param.")
    public void testProgressiveEnrollmentSettingAddedToEndpointParams() throws Exception {

        AuthenticationContext enabledContext = buildContext();
        process(enabledContext, null);
        Assert.assertEquals(enabledContext.getEndpointParams()
                .get(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), true);

        mockPasskeyConfigs(false, true);
        AuthenticationContext disabledContext = buildContext();
        process(disabledContext, null);
        Assert.assertEquals(disabledContext.getEndpointParams()
                .get(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), false);
    }

    @Test(description = "A2: an endpoint param set earlier in the login is not overwritten.")
    public void testExistingEndpointParamIsNotOverwritten() throws Exception {

        AuthenticationContext context = buildContext();
        context.addEndpointParam(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT, false);
        process(context, null);
        Assert.assertEquals(context.getEndpointParams()
                .get(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), false);
    }

    @Test(description = "A3: 'Create a passkey' records consent only when progressive enrollment is on.")
    public void testCreatePasskeyRecordsConsentOnlyWhenProgressiveEnrollmentOn() throws Exception {

        // On: consent is recorded and enrollment starts.
        AuthenticationContext context = buildContext();
        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        Assert.assertTrue(isConsentReceived(context));
        verify(response).sendRedirect(startsWith(ENROLL_PAGE_URL));

        // Off: consent is not recorded and enrollment does not start.
        Mockito.reset(response);
        mockPasskeyConfigs(false, false);
        AuthenticationContext disabledContext = buildContext();
        process(disabledContext, ScenarioTypes.INIT_FIDO_ENROLL);
        Assert.assertFalse(isConsentReceived(disabledContext));
        verify(response, never()).sendRedirect(startsWith(ENROLL_PAGE_URL));

        // On, another scenario: consent is not recorded (the consent page is shown instead).
        Mockito.reset(response);
        mockPasskeyConfigs(true, true);
        AuthenticationContext otherScenarioContext = buildContext();
        process(otherScenarioContext, ScenarioTypes.INIT_FIDO_AUTH);
        verify(response).sendRedirect(and(startsWith(STATUS_PAGE_URL), contains("keyExist=false")));
        verify(response, never()).sendRedirect(startsWith(ENROLL_PAGE_URL));
    }

    @Test(description = "A4: if the progressive enrollment setting can't be read, the login stops with an error.",
            expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "Error occurred while getting the authenticator configuration")
    public void testProgressiveEnrollmentSettingReadFailure() throws Exception {

        fidoUtilMock.when(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                        eq(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), any()))
                .thenThrow(new FIDOAuthenticatorServerException("store unavailable"));
        process(buildContext(), null);
    }

    // ---------------------------------------------------------------- B. First-time enrollment (no passkeys)

    @Test(description = "B5: with progressive enrollment off, a user without passkeys sees the 'no passkeys' page.")
    public void testNoPasskeysAndProgressiveEnrollmentOff() throws Exception {

        mockPasskeyConfigs(false, false);
        AuthenticationContext context = buildContext();
        context.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, true);

        Assert.assertEquals(process(context, null), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(and(startsWith(STATUS_PAGE_URL), contains("keyExist=false")));
        Assert.assertFalse(isConsentReceived(context));
    }

    @Test(description = "B6: a user without passkeys who hasn't asked to create one is asked first (consent page).")
    public void testNoPasskeysWithoutConsentShowsConsentPage() throws Exception {

        AuthenticationContext context = buildContext();

        Assert.assertEquals(process(context, null), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(and(startsWith(STATUS_PAGE_URL), contains("keyExist=false")));
        Assert.assertTrue(isConsentReceived(context));
        assertEnrollmentNotStarted();
    }

    @Test(description = "B7: after consent, a request without a scenario opens the enrollment page.")
    public void testNoPasskeysWithConsentAndNoScenarioStartsEnrollment() throws Exception {

        AuthenticationContext context = buildContextWithConsent();

        Assert.assertEquals(process(context, null), AuthenticatorFlowStatus.INCOMPLETE);
        assertEnrollmentPageOpened(context);
    }

    @Test(description = "B8: 'Create a passkey' opens the enrollment page with the WebAuthn creation options.")
    public void testFirstTimeEnrollmentStarts() throws Exception {

        AuthenticationContext context = buildContext();

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        assertEnrollmentPageOpened(context);
        Assert.assertEquals(countCalls("startFIDO2UsernamelessRegistration"), 1L);
    }

    @Test(description = "B9: submitting the new passkey stores it, names it and completes the step.")
    public void testFirstTimeEnrollmentFinishes() throws Exception {

        assertEnrollmentFinishes(buildContextWithConsent());
    }

    @Test(description = "B10: a user who is only identified is sent back to be authenticated before enrolling.")
    public void testFirstTimeEnrollmentFailsWhenUserOnlyIdentified() throws Exception {

        assertOnlyIdentifiedUserIsSentBack();
    }

    @Test(description = "B11: an app-native (API based) login of a user without passkeys shows the error page.")
    public void testApiBasedLoginWithoutPasskeysShowsErrorPage() throws Exception {

        when(request.getAttribute(FrameworkConstants.IS_API_BASED_AUTH_FLOW)).thenReturn(true);
        AuthenticationContext context = buildContextWithConsent();

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        Assert.assertEquals(context.getProperty(FIDOAuthenticatorConstants.IS_API_BASED_AND_NO_PASSKEY_ENROLLED),
                true);
        verify(response).sendRedirect(startsWith(ERROR_PAGE_URL));
        assertEnrollmentNotStarted();
    }

    @Test(description = "B11: if the redirect to the 'no passkey' error page fails, the login stops with an error.",
            expectedExceptions = AuthenticationFailedException.class)
    public void testApiBasedLoginWithoutPasskeysRedirectFailure() throws Exception {

        when(request.getAttribute(FrameworkConstants.IS_API_BASED_AUTH_FLOW)).thenReturn(true);
        doThrow(new IOException("connection closed")).when(response).sendRedirect(anyString());
        process(buildContext(), null);
    }

    // ---------------------------------------------------------------- C. Re-enrollment (passkeys exist)

    @Test(description = "C12: a user with passkeys who didn't ask to create one gets the normal passkey sign-in.")
    public void testUserWithPasskeysSignsInNormally() throws Exception {

        userHasPasskeys = true;
        AuthenticationContext context = buildContext();

        Assert.assertEquals(process(context, null), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(startsWith(SIGN_IN_PAGE_URL));
        assertEnrollmentNotStarted();
    }

    @Test(description = "C13: with re-enrollment on, a user with passkeys who asks for a new one can enroll it.")
    public void testReEnrollmentStarts() throws Exception {

        userHasPasskeys = true;
        AuthenticationContext context = buildContext();

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        assertEnrollmentPageOpened(context);
    }

    @Test(description = "C14: with re-enrollment off, a user with passkeys sees the 'passkeys already exist' page.")
    public void testReEnrollmentOffShowsPasskeysExistPage() throws Exception {

        mockPasskeyConfigs(true, false);
        assertPasskeysExistPage(buildContext());
    }

    @Test(description = "C15: with progressive enrollment off, re-enrollment is not allowed either.")
    public void testProgressiveEnrollmentOffBlocksReEnrollment() throws Exception {

        mockPasskeyConfigs(false, true);
        AuthenticationContext context = buildContextWithConsent();
        assertPasskeysExistPage(context);
        fidoUtilMock.verify(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                eq(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT), any()), never());
    }

    @Test(description = "C16: an app-native (API based) login is not re-enrolled.")
    public void testReEnrollmentSkippedForApiBasedLogin() throws Exception {

        when(request.getAttribute(FrameworkConstants.IS_API_BASED_AUTH_FLOW)).thenReturn(true);
        assertPasskeysExistPage(buildContext());
    }

    @Test(description = "C17: a user who is only identified is sent back to be authenticated before re-enrolling.")
    public void testReEnrollmentFailsWhenUserOnlyIdentified() throws Exception {

        userHasPasskeys = true;
        assertOnlyIdentifiedUserIsSentBack();
    }

    @Test(description = "C17: with log masking on, the only-identified check still sends the user back.")
    public void testReEnrollmentFailsWhenUserOnlyIdentifiedWithLogMasking() throws Exception {

        userHasPasskeys = true;
        boolean maskingBefore = LoggerUtils.isLogMaskingEnable;
        LoggerUtils.isLogMaskingEnable = true;
        try {
            assertOnlyIdentifiedUserIsSentBack();
            loggerUtilsMock.verify(() -> LoggerUtils.getMaskedContent(USERNAME));
        } finally {
            LoggerUtils.isLogMaskingEnable = maskingBefore;
        }
    }

    @Test(description = "C18: submitting the new passkey of a user who already has passkeys completes the step.")
    public void testReEnrollmentFinishes() throws Exception {

        userHasPasskeys = true;
        assertEnrollmentFinishes(buildContextWithConsent());
    }

    @Test(description = "C19: a user can re-enroll more than once.")
    public void testRepeatedReEnrollment() throws Exception {

        userHasPasskeys = true;
        for (int round = 1; round <= 2; round++) {
            AuthenticationContext context = buildContext();
            Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
            Assert.assertEquals(process(context, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE),
                    AuthenticatorFlowStatus.SUCCESS_COMPLETED);
            Assert.assertFalse(isConsentReceived(context));
        }
        Assert.assertEquals(countCalls("finishFIDO2Registration"), 2L);
    }

    @Test(description = "C20: if the re-enrollment setting can't be read, the login stops with an error.",
            expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "Error occurred while getting the authenticator configuration")
    public void testReEnrollmentSettingReadFailure() throws Exception {

        userHasPasskeys = true;
        fidoUtilMock.when(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                        eq(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT), any()))
                .thenThrow(new FIDOAuthenticatorServerException("store unavailable"));
        process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL);
    }

    // ---------------------------------------------------------------- D. Scenario switch

    @Test(dataProvider = "enrollmentKinds", description = "D22: cancelling the passkey prompt fails the step and " +
            "stores nothing.")
    public void testCancelEnrollmentFails(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        AuthenticationContext context = buildContextWithConsent();

        Assert.assertThrows(InvalidCredentialsException.class,
                () -> process(context, ScenarioTypes.CANCEL_FIDO_ENROLL, ERROR_CHALLENGE_RESPONSE));
        Assert.assertEquals(countCalls("finishFIDO2Registration"), 0L);
        Assert.assertNull(context.getSubject());
    }

    @Test(dataProvider = "enrollmentKinds", description = "D22: a cancel request that carries a valid response is " +
            "handled like a finish but leaves the step incomplete (current behaviour).")
    public void testCancelEnrollmentWithValidResponse(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        AuthenticationContext context = buildContextWithConsent();

        Assert.assertEquals(process(context, ScenarioTypes.CANCEL_FIDO_ENROLL, CHALLENGE_RESPONSE),
                AuthenticatorFlowStatus.INCOMPLETE);
        Assert.assertEquals(countCalls("finishFIDO2Registration"), 1L);
    }

    @Test(dataProvider = "enrollmentKinds", description = "D23: a finish request with an error, or without a " +
            "response, fails the step and stores nothing.")
    public void testFinishWithBadResponseFails(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        for (String badResponse : Arrays.asList(ERROR_CHALLENGE_RESPONSE, null)) {
            AuthenticationContext context = buildContextWithConsent();
            Assert.assertThrows(InvalidCredentialsException.class,
                    () -> process(context, ScenarioTypes.FINISH_FIDO_ENROLL, badResponse));
            Assert.assertNull(context.getSubject());
        }
        Assert.assertEquals(countCalls("finishFIDO2Registration"), 0L);
    }

    @Test(description = "D25: a cancelled or failed re-enrollment clears the consent, so a later passkey step in " +
            "the login signs in.")
    public void testFailedReEnrollmentClearsConsent() throws Exception {

        userHasPasskeys = true;
        AuthenticationContext cancelled = buildContextWithConsent();
        Assert.assertThrows(InvalidCredentialsException.class,
                () -> process(cancelled, ScenarioTypes.CANCEL_FIDO_ENROLL, ERROR_CHALLENGE_RESPONSE));
        Assert.assertEquals(cancelled.getProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED),
                false);

        finishEnrollmentError = new FIDO2AuthenticatorServerException("database down", null);
        AuthenticationContext failed = buildContextWithConsent();
        Assert.assertThrows(AuthenticationFailedException.class,
                () -> process(failed, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE));
        Assert.assertEquals(failed.getProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED),
                false);
    }

    @Test(description = "D25: a cancelled first enrollment keeps the consent, as before re-enrollment.")
    public void testCancelledFirstEnrollmentKeepsConsent() throws Exception {

        userHasPasskeys = false;
        AuthenticationContext context = buildContextWithConsent();
        Assert.assertThrows(InvalidCredentialsException.class,
                () -> process(context, ScenarioTypes.CANCEL_FIDO_ENROLL, ERROR_CHALLENGE_RESPONSE));
        Assert.assertEquals(context.getProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED),
                true);
    }

    @Test(dataProvider = "enrollmentKinds", description = "D24: an unknown scenario value opens the enrollment page.")
    public void testUnknownScenarioStartsEnrollment(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        AuthenticationContext context = buildContextWithConsent();

        Assert.assertEquals(process(context, "UNKNOWN_SCENARIO"), AuthenticatorFlowStatus.INCOMPLETE);
        assertEnrollmentPageOpened(context);
    }

    // ---------------------------------------------------------------- E. WebAuthn start and finish errors

    @Test(dataProvider = "enrollmentKinds", description = "E25: an error result from the WebAuthn start stops the " +
            "login.", expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "A system error occurred while serializing start passkey enrollment.*")
    public void testStartEnrollmentErrorResult(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        startEnrollmentResult = Either.left("error");
        process(buildContextWithConsent(), ScenarioTypes.INIT_FIDO_ENROLL);
    }

    @Test(dataProvider = "enrollmentKinds", description = "E25: if the WebAuthn creation options can't be " +
            "serialized, the login stops.", expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "A system error occurred while serializing start passkey enrollment.*")
    public void testStartEnrollmentSerializationFailure(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        fido2UtilMock.when(() -> org.wso2.carbon.identity.application.authenticator.fido2.util.FIDOUtil
                .writeJson(any())).thenThrow(new JsonProcessingException("cannot serialize") { });
        process(buildContextWithConsent(), ScenarioTypes.INIT_FIDO_ENROLL);
    }

    @Test(description = "E25: empty WebAuthn creation options are not sent to the enrollment page.")
    public void testStartEnrollmentWithEmptyData() throws Exception {

        fido2UtilMock.when(() -> org.wso2.carbon.identity.application.authenticator.fido2.util.FIDOUtil
                .writeJson(any())).thenReturn("");
        process(buildContextWithConsent(), ScenarioTypes.INIT_FIDO_ENROLL);
        verify(response).sendRedirect(and(startsWith(ENROLL_PAGE_URL), contains("&data=null")));
    }

    @Test(dataProvider = "enrollmentKinds", description = "E26: an untrusted origin stops the login and tells the " +
            "user why.")
    public void testStartEnrollmentUntrustedOrigin(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        startEnrollmentError = new FIDO2AuthenticatorClientException("untrusted origin", "FIDO-60001");
        AuthenticationContext context = buildContextWithConsent();

        AuthenticationFailedException error = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(context, ScenarioTypes.INIT_FIDO_ENROLL));
        Assert.assertTrue(error.getMessage().startsWith("FIDO2 trusted origin:"));
        Assert.assertNotNull(context.getProperty(AUTHENTICATOR_MESSAGE));
    }

    @Test(dataProvider = "enrollmentKinds", description = "E25: a server error in the WebAuthn start stops the login.",
            expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "A system error occurred while starting fido registration.*")
    public void testStartEnrollmentServerError(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        startEnrollmentError = new FIDO2AuthenticatorServerException("database down", null);
        process(buildContextWithConsent(), ScenarioTypes.INIT_FIDO_ENROLL);
    }

    @Test(dataProvider = "enrollmentKinds", description = "E27: a server error while storing the new passkey stops " +
            "the login.", expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "A system error occurred while finishing passkey enrollment.")
    public void testFinishEnrollmentServerError(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        finishEnrollmentError = new FIDO2AuthenticatorServerException("database down", null);
        process(buildContextWithConsent(), ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE);
    }

    @Test(dataProvider = "enrollmentKinds", description = "E27: a client error while storing the new passkey stops " +
            "the login and tells the user why.")
    public void testFinishEnrollmentClientError(boolean hasPasskeys) throws Exception {

        userHasPasskeys = hasPasskeys;
        finishEnrollmentError = new FIDO2AuthenticatorClientException("invalid response", "FIDO-60002");
        AuthenticationContext context = buildContextWithConsent();

        AuthenticationFailedException error = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(context, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE));
        Assert.assertEquals(error.getMessage(), "Client error while finishing passkey enrollment.");
        Assert.assertNotNull(context.getProperty(AUTHENTICATOR_MESSAGE));
        Assert.assertNull(context.getSubject());
    }

    @Test(description = "E27: without a display name, the new passkey keeps its default name.")
    public void testFinishEnrollmentWithoutDisplayName() throws Exception {

        AuthenticationContext context = buildContextWithConsent();
        when(request.getParameter(FIDOAuthenticatorConstants.FIDO_KEY_DISPLAY_NAME)).thenReturn(null);

        Assert.assertEquals(process(context, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE, false),
                AuthenticatorFlowStatus.SUCCESS_COMPLETED);
        Assert.assertEquals(countCalls("updateFIDO2DeviceDisplayName"), 0L);
    }

    @Test(description = "E27: a client or server error while naming the new passkey stops the login.")
    public void testFinishEnrollmentDisplayNameErrors() throws Exception {

        displayNameError = new FIDO2AuthenticatorClientException("no such credential", "FIDO-60003");
        AuthenticationContext clientErrorContext = buildContextWithConsent();
        AuthenticationFailedException clientError = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(clientErrorContext, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE));
        Assert.assertTrue(clientError.getMessage().startsWith("Error while updating display name of passkey."));
        Assert.assertNotNull(clientErrorContext.getProperty(AUTHENTICATOR_MESSAGE));

        displayNameError = new FIDO2AuthenticatorServerException("database down", null);
        AuthenticationFailedException serverError = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(buildContextWithConsent(), ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE));
        Assert.assertTrue(serverError.getMessage().startsWith("A system error occurred while updating display name"));
    }

    // ---------------------------------------------------------------- F. Page and redirect errors

    @Test(description = "F28: if a redirect to the consent, status or enrollment page fails, the login stops.")
    public void testRedirectFailures() throws Exception {

        doThrow(new IOException("connection closed")).when(response).sendRedirect(anyString());

        // Consent page (no passkeys, no consent yet).
        AuthenticationFailedException consentError = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(buildContext(), null));
        Assert.assertEquals(consentError.getMessage(),
                "Could not initiate passkey enrollment consent retrieving request");

        // Status page (passkeys exist, re-enrollment off).
        mockPasskeyConfigs(true, false);
        userHasPasskeys = true;
        AuthenticationFailedException statusError = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL));
        Assert.assertEquals(statusError.getMessage(),
                "Could not redirect the user to passkeys existence status display page");

        // Enrollment page.
        mockPasskeyConfigs(true, true);
        AuthenticationFailedException enrollError = Assert.expectThrows(AuthenticationFailedException.class,
                () -> process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL));
        Assert.assertEquals(enrollError.getMessage(), "Could not initiate passkey enrollment request");
    }

    @Test(description = "F29: without configured page URLs, the pages are built from the authentication endpoint.")
    public void testDefaultPageUrls() throws Exception {

        authenticatorParameters.remove(FIDOAuthenticatorConstants.FIDO2_ENROLL);
        authenticatorParameters.remove(FIDOAuthenticatorConstants.FIDO2_PASSKEY_STATUS);

        process(buildContext(), null);
        verify(response).sendRedirect(startsWith(STATUS_PAGE_URL));

        process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL);
        verify(response).sendRedirect(startsWith(ENROLL_PAGE_URL));
    }

    @Test(description = "F30: relative page URLs are made absolute; a URL that can't be built stops the login.")
    public void testRelativePageUrls() throws Exception {

        authenticatorParameters.put(FIDOAuthenticatorConstants.FIDO2_ENROLL, "/authenticationendpoint/enroll.jsp");
        authenticatorParameters.put(FIDOAuthenticatorConstants.FIDO2_PASSKEY_STATUS,
                "/authenticationendpoint/status.jsp");
        ServiceURLBuilder builder = mock(ServiceURLBuilder.class);
        ServiceURL serviceURL = mock(ServiceURL.class);
        serviceURLBuilderMock.when(ServiceURLBuilder::create).thenReturn(builder);
        when(builder.addPath(any())).thenReturn(builder);
        when(builder.build()).thenReturn(serviceURL);
        when(serviceURL.getAbsolutePublicURL()).thenReturn("https://is.example.com/absolute");

        process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL);
        verify(response).sendRedirect("https://is.example.com/absolute");

        when(builder.build()).thenThrow(new URLBuilderException("bad host"));
        // Consent page, status page and enrollment page each report the URL failure.
        Assert.assertEquals(Assert.expectThrows(AuthenticationFailedException.class,
                        () -> process(buildContext(), null)).getMessage(),
                "Error while building passkey enrollment consent redirect URL.");
        mockPasskeyConfigs(true, false);
        userHasPasskeys = true;
        Assert.assertEquals(Assert.expectThrows(AuthenticationFailedException.class,
                        () -> process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL)).getMessage(),
                "Error while building passkeys existence status display page URL.");
        mockPasskeyConfigs(true, true);
        Assert.assertEquals(Assert.expectThrows(AuthenticationFailedException.class,
                        () -> process(buildContext(), ScenarioTypes.INIT_FIDO_ENROLL)).getMessage(),
                "Error while building passkey enrollment redirection URL.");
    }

    @Test(description = "F31: finishing an enrollment when no user is known stops the login.",
            expectedExceptions = AuthenticationFailedException.class,
            expectedExceptionsMessageRegExp = "Passkey enrollment failed! Cannot proceed further without " +
                    "identifying the user")
    public void testFinishEnrollmentWithoutUser() throws Exception {

        when(request.getParameter(FIDOAuthenticatorConstants.CHALLENGE_RESPONSE)).thenReturn(CHALLENGE_RESPONSE);
        fidoAuthenticator.processPasskeyEnrollmentResponse(request, response, buildContextWithoutUser());
    }

    // ---------------------------------------------------------------- G. Federated users

    @Test(description = "G32: a federated user enrolls under the local account the IdP provisioned for them.")
    public void testFederatedUserEnrollsAsProvisionedUser() throws Exception {

        mockFederatedUser(USERNAME);
        AuthenticationContext context = buildFederatedContext();
        context.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, true);

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(startsWith(ENROLL_PAGE_URL));
        assertStartEnrollmentUser(JIT_USER_STORE_DOMAIN + "/" + USERNAME);

        Assert.assertEquals(process(context, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE),
                AuthenticatorFlowStatus.SUCCESS_COMPLETED);
        Assert.assertEquals(context.getSubject().getUserStoreDomain(), JIT_USER_STORE_DOMAIN);
        Assert.assertEquals(context.getSubject().getUserName(), USERNAME);
    }

    @Test(description = "G33: a federated user who wasn't provisioned sees the error page and can't enroll.")
    public void testUnprovisionedFederatedUserCannotEnroll() throws Exception {

        mockFederatedUser(null);
        AuthenticationContext context = buildFederatedContext();
        context.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, true);

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(startsWith(ERROR_PAGE_URL));
        assertEnrollmentNotStarted();
    }

    // ---------------------------------------------------------------- H. No user resolved yet

    @Test(description = "H34: before any user is known, a 'Create a passkey' request fails the step and keeps the " +
            "username for the next step.")
    public void testNoUserWithConsentKeepsUsername() throws Exception {

        AuthenticationContext context = buildContextWithoutUser();
        when(request.getParameter(FIDOAuthenticatorConstants.USER_NAME)).thenReturn(USERNAME);

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.FAIL_COMPLETED);
        Assert.assertEquals(persistedUsername(context), USERNAME);
        assertEnrollmentNotStarted();
    }

    @Test(description = "H35: before any user is known, a 'Create a passkey' request without a username fails the " +
            "step without saving a username.")
    public void testNoUserWithConsentWithoutUsername() throws Exception {

        AuthenticationContext context = buildContextWithoutUser();

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.FAIL_COMPLETED);
        Assert.assertNull(persistedUsername(context));
    }

    @Test(description = "H34: before any user is known, a login without an enrollment request starts the normal " +
            "passkey sign-in, whatever the progressive enrollment setting.")
    public void testNoUserWithoutEnrollmentRequestSignsIn() throws Exception {

        AuthenticationContext withoutConsent = buildContextWithoutUser();
        withoutConsent.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, false);
        Assert.assertEquals(process(withoutConsent, null), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(startsWith(SIGN_IN_PAGE_URL));

        Mockito.reset(response);
        mockPasskeyConfigs(false, false);
        Assert.assertEquals(process(buildContextWithoutUser(), null), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(startsWith(SIGN_IN_PAGE_URL));
        assertEnrollmentNotStarted();
    }

    // ---------------------------------------------------------------- I. Re-enrollment connector setting

    @Test(description = "I36: the re-enrollment setting is part of the FIDO connector, with a name and description.")
    public void testReEnrollmentConnectorProperty() {

        FIDOAuthenticatorConfigImpl connector = new FIDOAuthenticatorConfigImpl();
        List<String> names = Arrays.asList(connector.getPropertyNames());

        Assert.assertTrue(names.contains(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT));
        Assert.assertEquals(connector.getPropertyNameMapping().get(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT),
                "Enable passkey re-enrollment");
        Assert.assertTrue(connector.getPropertyDescriptionMapping().get(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT)
                .startsWith("Allow users who already have passkeys to enroll a new passkey during login"));
    }

    @Test(description = "I37: re-enrollment is off by default and the server configuration can turn it on.")
    public void testReEnrollmentConnectorDefault() throws Exception {

        FIDOAuthenticatorConfigImpl connector = new FIDOAuthenticatorConfigImpl();
        Properties defaults = connector.getDefaultPropertyValues(SUPER_TENANT_DOMAIN);
        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT), "false");

        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), "false");
        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_USERNAMELESS_AUTHENTICATION), "true");

        identityUtilMock.when(() -> IdentityUtil.getProperty(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT))
                .thenReturn("true");
        identityUtilMock.when(() -> IdentityUtil.getProperty(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT))
                .thenReturn("true");
        identityUtilMock.when(() -> IdentityUtil.getProperty(ConnectorConfig.ENABLE_USERNAMELESS_AUTHENTICATION))
                .thenReturn("false");
        defaults = connector.getDefaultPropertyValues(SUPER_TENANT_DOMAIN);
        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT), "true");
        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), "true");
        Assert.assertEquals(defaults.get(ConnectorConfig.ENABLE_USERNAMELESS_AUTHENTICATION), "false");
        Assert.assertNull(connector.getDefaultPropertyValues(new String[0], SUPER_TENANT_DOMAIN));
    }

    // ---------------------------------------------------------------- Helpers

    private AuthenticatorFlowStatus process(AuthenticationContext context, String scenario) throws Exception {

        return process(context, scenario, null);
    }

    private AuthenticatorFlowStatus process(AuthenticationContext context, String scenario, String challengeResponse)
            throws Exception {

        return process(context, scenario, challengeResponse, true);
    }

    private AuthenticatorFlowStatus process(AuthenticationContext context, String scenario, String challengeResponse,
                                            boolean withDisplayName) throws Exception {

        when(request.getParameter(FIDOAuthenticatorConstants.SCENARIO)).thenReturn(scenario);
        when(request.getParameter(FIDOAuthenticatorConstants.CHALLENGE_RESPONSE)).thenReturn(challengeResponse);
        if (withDisplayName) {
            when(request.getParameter(FIDOAuthenticatorConstants.FIDO_KEY_DISPLAY_NAME)).thenReturn(DISPLAY_NAME);
        }
        return fidoAuthenticator.process(request, response, context);
    }

    private void mockPasskeyConfigs(boolean progressiveEnrollment, boolean reEnrollment) {

        fidoUtilMock.when(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                        eq(ConnectorConfig.ENABLE_PASSKEY_PROGRESSIVE_ENROLLMENT), any()))
                .thenReturn(String.valueOf(progressiveEnrollment));
        fidoUtilMock.when(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                        eq(ConnectorConfig.ENABLE_PASSKEY_RE_ENROLLMENT), any()))
                .thenReturn(String.valueOf(reEnrollment));
        fidoUtilMock.when(() -> FIDOUtil.getFIDOAuthenticatorConfig(
                        eq(ConnectorConfig.ENABLE_USERNAMELESS_AUTHENTICATION), any()))
                .thenReturn("false");
    }

    private void mockFederatedUser(String provisionedUsername) throws Exception {

        federatedAuthenticatorUtilMock.when(() -> FederatedAuthenticatorUtil
                .getLocalUsernameAssociatedWithFederatedUser(anyString(), any())).thenReturn(provisionedUsername);
        JustInTimeProvisioningConfig provisioningConfig = new JustInTimeProvisioningConfig();
        provisioningConfig.setProvisioningUserStore(JIT_USER_STORE_DOMAIN);
        IdentityProvider idp = new IdentityProvider();
        idp.setJustInTimeProvisioningConfig(provisioningConfig);
        when(idpManager.getIdPByName(anyString(), anyString())).thenReturn(idp);
    }

    private AuthenticationContext buildContext() {

        AuthenticatedUser user = AuthenticatedUser.createLocalAuthenticatedUserFromSubjectIdentifier(USERNAME);
        user.setFederatedUser(false);
        user.setUserName(USERNAME);
        user.setUserStoreDomain(USER_STORE_DOMAIN);
        user.setTenantDomain(SUPER_TENANT_DOMAIN);
        return buildContext(user);
    }

    private AuthenticationContext buildContextWithConsent() {

        AuthenticationContext context = buildContext();
        context.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, true);
        return context;
    }

    private AuthenticationContext buildFederatedContext() {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setFederatedUser(true);
        user.setFederatedIdPName("Google");
        user.setUserName("john@gmail.com");
        user.setAuthenticatedSubjectIdentifier("john@gmail.com");
        user.setUserId("federated-user-id");
        user.setTenantDomain(SUPER_TENANT_DOMAIN);
        return buildContext(user);
    }

    private AuthenticationContext buildContextWithoutUser() {

        AuthenticationContext context = buildContext((AuthenticatedUser) null);
        context.setProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED, true);
        return context;
    }

    private AuthenticationContext buildContext(AuthenticatedUser user) {

        StepConfig stepConfig = new StepConfig();
        stepConfig.setAuthenticatedUser(user);
        stepConfig.setSubjectAttributeStep(true);
        Map<Integer, StepConfig> stepMap = new HashMap<>();
        stepMap.put(1, stepConfig);
        SequenceConfig sequenceConfig = new SequenceConfig();
        sequenceConfig.setStepMap(stepMap);

        AuthenticationContext context = new AuthenticationContext();
        context.setSequenceConfig(sequenceConfig);
        context.setContextIdentifier(UUID.randomUUID().toString());
        context.setTenantDomain(SUPER_TENANT_DOMAIN);
        context.setServiceProviderName(APP_NAME);
        context.setQueryParams("client_id=passkey-app");
        context.setCallerSessionKey(UUID.randomUUID().toString());
        return context;
    }

    private boolean isConsentReceived(AuthenticationContext context) {

        return Boolean.TRUE.equals(
                context.getProperty(FIDOAuthenticatorConstants.IS_PASSKEY_CREATION_CONSENT_RECEIVED));
    }

    private String persistedUsername(AuthenticationContext context) {

        Map<String, String> commonParams =
                context.getAuthenticatorParams(FrameworkConstants.JSAttributes.JS_COMMON_OPTIONS);
        return commonParams == null ? null : commonParams.get(FrameworkConstants.JSAttributes.JS_OPTIONS_USERNAME);
    }

    private void assertEnrollmentPageOpened(AuthenticationContext context) throws Exception {

        verify(response).sendRedirect(and(startsWith(ENROLL_PAGE_URL),
                and(contains("sessionDataKey=" + context.getContextIdentifier()),
                        and(contains("&data=%7B%22publicKeyCredentialCreationOptions%22"),
                                contains("&sp=" + APP_NAME)))));
    }

    private void assertEnrollmentNotStarted() throws Exception {

        verify(response, never()).sendRedirect(startsWith(ENROLL_PAGE_URL));
        Assert.assertEquals(countCalls("startFIDO2UsernamelessRegistration"), 0L);
    }

    private void assertEnrollmentFinishes(AuthenticationContext context) throws Exception {

        Assert.assertEquals(process(context, ScenarioTypes.FINISH_FIDO_ENROLL, CHALLENGE_RESPONSE),
                AuthenticatorFlowStatus.SUCCESS_COMPLETED);
        Assert.assertEquals(countCalls("finishFIDO2Registration"), 1L);
        Assert.assertEquals(countCalls("updateFIDO2DeviceDisplayName"), 1L);
        assertDisplayNameSaved();
        Assert.assertEquals(context.getSubject().getUserName(), USERNAME);
        Assert.assertFalse(isConsentReceived(context));
    }

    private void assertOnlyIdentifiedUserIsSentBack() throws Exception {

        frameworkUtilsMock.when(() -> FrameworkUtils.isPreviousIdPAuthenticationFlowHandler(any())).thenReturn(true);
        AuthenticationContext context = buildContext();

        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.FAIL_COMPLETED);
        Assert.assertTrue(isConsentReceived(context));
        Assert.assertEquals(persistedUsername(context), USERNAME);
        verify(response, never()).sendRedirect(anyString());
        assertEnrollmentNotStarted();
    }

    private void assertPasskeysExistPage(AuthenticationContext context) throws Exception {

        userHasPasskeys = true;
        Assert.assertEquals(process(context, ScenarioTypes.INIT_FIDO_ENROLL), AuthenticatorFlowStatus.INCOMPLETE);
        verify(response).sendRedirect(and(startsWith(STATUS_PAGE_URL), contains("keyExist=true")));
        Assert.assertFalse(isConsentReceived(context));
        assertEnrollmentNotStarted();
    }

    private void assertDisplayNameSaved() {

        boolean saved = webAuthnServices.constructed().stream()
                .flatMap(service -> Mockito.mockingDetails(service).getInvocations().stream())
                .anyMatch(invocation -> "updateFIDO2DeviceDisplayName".equals(invocation.getMethod().getName())
                        && CREDENTIAL_ID.equals(invocation.getArguments()[0])
                        && DISPLAY_NAME.equals(invocation.getArguments()[1]));
        Assert.assertTrue(saved, "The display name of the new passkey was not saved.");
    }

    private void assertStartEnrollmentUser(String expectedUserPrefix) {

        boolean matched = webAuthnServices.constructed().stream()
                .flatMap(service -> Mockito.mockingDetails(service).getInvocations().stream())
                .anyMatch(invocation -> "startFIDO2UsernamelessRegistration".equals(invocation.getMethod().getName())
                        && String.valueOf(invocation.getArguments()[1]).startsWith(expectedUserPrefix));
        Assert.assertTrue(matched, "Enrollment did not start for user " + expectedUserPrefix);
    }

    private long countCalls(String methodName) {

        return webAuthnServices.constructed().stream()
                .flatMap(service -> Mockito.mockingDetails(service).getInvocations().stream())
                .filter(invocation -> methodName.equals(invocation.getMethod().getName()))
                .count();
    }
}
