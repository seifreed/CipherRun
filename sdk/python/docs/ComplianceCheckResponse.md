# ComplianceCheckResponse


## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**disclaimer** | **str** | Scope limitation for external TLS posture checks | 
**evaluated_at** | **str** | Evaluation timestamp | 
**failed_endpoints** | [**List[ScanEndpointFailure]**](ScanEndpointFailure.md) | The addresses or MX hosts the scan could not scan | [optional] 
**failed_phases** | [**List[ScanPhaseFailure]**](ScanPhaseFailure.md) | The phases of the scan that could not complete | [optional] 
**framework_id** | **str** | Framework ID | 
**framework_name** | **str** | Framework name | 
**framework_version** | **str** | Framework version | 
**incomplete** | **bool** | Whether the scan the framework judged left part of the target out: a phase that could not complete, or an address or MX host that could not be scanned (&#x60;failed_phases&#x60;, &#x60;failed_endpoints&#x60;). &#x60;status&#x60; judges what the scan measured; the CLI exits 1 for the same scan | 
**requirements** | [**List[RequirementResult]**](RequirementResult.md) | Detailed requirement results | [optional] 
**rule_pack_sha256** | **str** | SHA-256 of the exact loaded rule pack YAML | [optional] 
**rule_pack_version** | **str** | Independently versioned CipherRun rule pack | [optional] 
**source_url** | **str** | Primary publication URL mapped by this pack | [optional] 
**source_version** | **str** | Primary publication version mapped by this pack | [optional] 
**status** | **str** | Overall compliance status | 
**summary** | [**ComplianceSummary**](ComplianceSummary.md) | Compliance summary | 
**target** | **str** | Target evaluated | 

## Example

```python
from cipherrun_client.models.compliance_check_response import ComplianceCheckResponse

# TODO update the JSON string below
json = "{}"
# create an instance of ComplianceCheckResponse from a JSON string
compliance_check_response_instance = ComplianceCheckResponse.from_json(json)
# print the JSON string representation of the object
print(ComplianceCheckResponse.to_json())

# convert the object into a dict
compliance_check_response_dict = compliance_check_response_instance.to_dict()
# create an instance of ComplianceCheckResponse from a dict
compliance_check_response_from_dict = ComplianceCheckResponse.from_dict(compliance_check_response_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


