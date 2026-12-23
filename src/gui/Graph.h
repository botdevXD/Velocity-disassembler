#pragma once
#include <cstddef>
#include <vector>

namespace velocity_dism::gui {

struct Graph {
    enum Kind : unsigned char { Taken, NotTaken, Always };

    struct Node { float w = 0, h = 0, x = 0, y = 0; };
    struct Edge { int from = 0, to = 0; Kind kind = Always; };
    struct Line { float x0, y0, x1, y1; Kind kind; };
    struct Arrow { float x, y; Kind kind; };

    std::vector<Node>  nodes;
    std::vector<Edge>  edges;
    std::vector<Line>  lines;
    std::vector<Arrow> arrows;
    float              w = 0, h = 0;

    bool layout();
};

}
