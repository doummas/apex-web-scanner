def run(client, p):
    r = client.chat.completions.create(model='m', messages=p)
    code = r.choices[0].message.content
    eval(code)
