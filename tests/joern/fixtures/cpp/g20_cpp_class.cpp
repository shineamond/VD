class GoldenCounter {
public:
    explicit GoldenCounter(int start) : value_(start) {}

    int golden_cpp_class(int delta) {
        value_ += delta;
        return value_;
    }

private:
    int value_;
};
