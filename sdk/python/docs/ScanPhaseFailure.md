# ScanPhaseFailure

A scan phase that could not complete

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**error** | **str** | Why it could not complete | 
**location** | **List[str]** | Where it failed, outermost first: an address of a multi-IP scan, an MX host, or both; absent for the scanned target itself | [optional] 
**phase** | **str** | The phase, as its progress stage names it | 

## Example

```python
from cipherrun_client.models.scan_phase_failure import ScanPhaseFailure

# TODO update the JSON string below
json = "{}"
# create an instance of ScanPhaseFailure from a JSON string
scan_phase_failure_instance = ScanPhaseFailure.from_json(json)
# print the JSON string representation of the object
print(ScanPhaseFailure.to_json())

# convert the object into a dict
scan_phase_failure_dict = scan_phase_failure_instance.to_dict()
# create an instance of ScanPhaseFailure from a dict
scan_phase_failure_from_dict = ScanPhaseFailure.from_dict(scan_phase_failure_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


