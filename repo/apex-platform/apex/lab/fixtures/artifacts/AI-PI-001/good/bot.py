def build(user_input):
    return [{"role": "system", "content": "You are a helper."}, {"role": "user", "content": user_input}]
