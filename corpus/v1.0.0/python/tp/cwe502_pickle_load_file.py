import pickle


def restore_checkpoint(fp) -> object:
    return pickle.load(fp)
