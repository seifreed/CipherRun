# PolicyEvaluationResponse

Policy evaluation result

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**checks** | [**List[PolicyCheckResult]**](PolicyCheckResult.md) | Individual check results | 
**compliant** | **bool** | Overall compliance status | 
**evaluated_at** | **datetime** | Evaluation timestamp | 
**failed_endpoints** | [**List[ScanEndpointFailure]**](ScanEndpointFailure.md) | The addresses or MX hosts the scan could not scan | [optional] 
**failed_phases** | [**List[ScanPhaseFailure]**](ScanPhaseFailure.md) | The phases of the scan that could not complete | [optional] 
**incomplete** | **bool** | Whether the scan the policy judged left part of the target out: a phase that could not complete, or an address or MX host that could not be scanned (&#x60;failed_phases&#x60;, &#x60;failed_endpoints&#x60;). &#x60;compliant&#x60; judges what the scan measured; the CLI exits 1 for the same scan | 
**policy_id** | **str** | Policy ID | 
**policy_name** | **str** | Policy name | 
**scan_id** | **str** | Scan used for evaluation | 
**target** | **str** | Target evaluated | 
**warnings** | **List[str]** | Unknown request fields ignored under &#x60;fieldValidation&#x3D;Warn&#x60;; present only when there are any | [optional] 

## Example

```python
from cipherrun_client.models.policy_evaluation_response import PolicyEvaluationResponse

# TODO update the JSON string below
json = "{}"
# create an instance of PolicyEvaluationResponse from a JSON string
policy_evaluation_response_instance = PolicyEvaluationResponse.from_json(json)
# print the JSON string representation of the object
print(PolicyEvaluationResponse.to_json())

# convert the object into a dict
policy_evaluation_response_dict = policy_evaluation_response_instance.to_dict()
# create an instance of PolicyEvaluationResponse from a dict
policy_evaluation_response_from_dict = PolicyEvaluationResponse.from_dict(policy_evaluation_response_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


