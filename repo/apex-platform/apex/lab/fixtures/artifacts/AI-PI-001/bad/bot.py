def build(user_input):
    return [{"role": "system", "content": f"You are a helper. The user said: {user_input}"}]
