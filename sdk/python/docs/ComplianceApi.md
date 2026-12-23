# cipherrun_client.ComplianceApi

All URIs are relative to *http://localhost:8080*

Method | HTTP request | Description
------------- | ------------- | -------------
[**check_compliance**](ComplianceApi.md#check_compliance) | **GET** /api/v1/compliance/{framework} | Check compliance


# **check_compliance**
> ComplianceCheckResponse check_compliance(framework, target=target, format=format, detailed=detailed)

Check compliance

Runs a compliance check against a specific framework

### Example

* Api Key Authentication (api_key):
* Bearer Authentication (bearer):

```python
import cipherrun_client
from cipherrun_client.models.compliance_check_response import ComplianceCheckResponse
from cipherrun_client.rest import ApiException
from pprint import pprint

# Defining the host is optional and defaults to http://localhost:8080
# See configuration.py for a list of all supported configuration parameters.
configuration = cipherrun_client.Configuration(
    host = "http://localhost:8080"
)

# The client must configure the authentication and authorization parameters
# in accordance with the API server security policy.
# Examples for each auth method are provided below, use the example that
# satisfies your auth use case.

# Configure API key authorization: api_key
configuration.api_key['api_key'] = os.environ["API_KEY"]

# Uncomment below to setup prefix (e.g. Bearer) for API key, if needed
# configuration.api_key_prefix['api_key'] = 'Bearer'

# Configure Bearer authorization: bearer
configuration = cipherrun_client.Configuration(
    access_token = os.environ["BEARER_TOKEN"]
)

# Enter a context with an instance of the API client
with cipherrun_client.ApiClient(configuration) as api_client:
    # Create an instance of the API class
    api_instance = cipherrun_client.ComplianceApi(api_client)
    framework = 'framework_example' # str | Compliance framework (pci-dss-v4, nist-sp800-52r2, etc.)
    target = 'target_example' # str | Target to check (hostname:port) (optional)
    format = 'format_example' # str | Output format (json, terminal, csv) (optional)
    detailed = True # bool | Include detailed requirement information (optional)

    try:
        # Check compliance
        api_response = api_instance.check_compliance(framework, target=target, format=format, detailed=detailed)
        print("The response of ComplianceApi->check_compliance:\n")
        pprint(api_response)
    except Exception as e:
        print("Exception when calling ComplianceApi->check_compliance: %s\n" % e)
```



### Parameters


Name | Type | Description  | Notes
------------- | ------------- | ------------- | -------------
 **framework** | **str**| Compliance framework (pci-dss-v4, nist-sp800-52r2, etc.) | 
 **target** | **str**| Target to check (hostname:port) | [optional] 
 **format** | **str**| Output format (json, terminal, csv) | [optional] 
 **detailed** | **bool**| Include detailed requirement information | [optional] 

### Return type

[**ComplianceCheckResponse**](ComplianceCheckResponse.md)

### Authorization

[api_key](../README.md#api_key), [bearer](../README.md#bearer)

### HTTP request headers

 - **Content-Type**: Not defined
 - **Accept**: application/json, text/plain, text/csv

### HTTP response details

| Status code | Description | Response headers |
|-------------|-------------|------------------|
**200** | Compliance report |  -  |
**400** | Invalid framework or target; or Query string or path parameter is invalid (error code &#x60;INVALID_QUERY&#x60;, &#x60;INVALID_PATH&#x60; or &#x60;BAD_REQUEST&#x60;) |  -  |
**401** | Missing, invalid, expired or revoked API key (error code &#x60;UNAUTHORIZED&#x60;) |  * WWW-Authenticate - Always &#x60;Bearer realm&#x3D;\&quot;cipherrun\&quot;&#x60; (RFC 9110 §15.5.2, RFC 6750 §3) <br>  |
**403** | The API key lacks User permission |  -  |
**404** | Framework not found |  -  |
**429** | Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address |  * Retry-After - Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications <br>  * X-RateLimit-Limit - Requests allowed per window, or failed authentications allowed per window when the client address is throttled <br>  * X-RateLimit-Remaining - Always 0 on this response <br>  * X-RateLimit-Reset - Unix time the client may retry (the window ends or the address block lifts) <br>  |
**500** | The scan of the target failed for a reason other than the target itself, or the report could not be built (error code &#x60;INTERNAL_ERROR&#x60;) |  -  |
**502** | The target could not be resolved (error code &#x60;TARGET_DNS_FAILED&#x60;), refused the connection (&#x60;TARGET_UNREACHABLE&#x60;) or did not complete the TLS handshake (&#x60;TARGET_HANDSHAKE_FAILED&#x60;) |  -  |
**503** | Request exceeded the server&#39;s request timeout (error code &#x60;TIMEOUT&#x60;) |  * Retry-After - Sent only with error code &#x60;TIMEOUT&#x60;: seconds to wait before retrying (always 30); other 503 answers carry no &#x60;Retry-After&#x60; <br>  |
**504** | The target did not answer in time (error code &#x60;TARGET_TIMEOUT&#x60;) |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

