import re


def root_image_path(metadata):
    if type(metadata) is not dict:
        raise ValueError("metadata must be a dict")
    required_keys = {"label", "basedir", "rootImage"}
    if set(metadata) != required_keys:
        raise ValueError("metadata must have exactly keys label, basedir, rootImage")
    label = metadata.get("label")
    basedir = metadata.get("basedir")
    rootImage = metadata.get("rootImage")
    if not isinstance(label, str):
        raise ValueError("label must be a string")
    if not isinstance(basedir, str):
        raise ValueError("basedir must be a string")
    if not isinstance(rootImage, str):
        raise ValueError("rootImage must be a string")
    label_pattern = re.fullmatch(r"[A-Za-z0-9_-]{1,64}", label)
    basedir_pattern = re.fullmatch(r"[A-Za-z0-9_-]{1,64}", basedir)
    if not label_pattern or not basedir_pattern:
        raise ValueError("label and basedir must match ASCII [A-Za-z0-9_-]{1,64}")
    expected_rootImage1 = basedir + "/x86_64/airootfs.sfs"
    expected_rootImage2 = basedir + "/x86_64/airootfs.erofs"
    if rootImage != expected_rootImage1 and rootImage != expected_rootImage2:
        raise ValueError(
            "rootImage must equal basedir + '/x86_64/airootfs.sfs' or basedir + '/x86_64/airootfs.erofs'"
        )
    return rootImage
