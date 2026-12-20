def ask(q):
    return vectorstore.similarity_search(q, k=5)
