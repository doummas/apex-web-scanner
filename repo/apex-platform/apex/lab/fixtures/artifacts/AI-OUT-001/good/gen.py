def run(client, p):
    r = client.chat.completions.create(model='m', messages=p)
    return r.choices[0].message.content
