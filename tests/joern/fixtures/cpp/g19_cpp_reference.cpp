int golden_cpp_reference(const int &value) {
    const int &alias = value;
    return alias + 1;
}
