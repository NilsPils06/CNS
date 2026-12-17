import requests

text = "or 1=1"

r = requests.get("http://cns-test.idlab.uantwerpen.be:50010/")

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)

r = requests.get("http://cns-test.idlab.uantwerpen.be:50010/search", params={"q": text})

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)
