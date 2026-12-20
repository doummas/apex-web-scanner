def ask(q, user):
    return vectorstore.similarity_search(q, k=5, filter={'tenant': user.tenant})
